package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
)

// Upstream is the pinned upstream build, from upstream.env.
type Upstream struct {
	Tun2SocksVersion string
	GoVersion        string
}

func loadUpstream(file string) (Upstream, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return Upstream{}, err
	}
	values := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Upstream{}, fmt.Errorf("%s: bad line %q", file, line)
		}
		values[key] = value
	}
	u := Upstream{
		Tun2SocksVersion: values["TUN2SOCKS_VERSION"],
		GoVersion:        values["GO_VERSION"],
	}
	if u.Tun2SocksVersion == "" || u.GoVersion == "" {
		return Upstream{}, fmt.Errorf("%s: TUN2SOCKS_VERSION and GO_VERSION are required", file)
	}
	return u, nil
}

// verify checks a built .gzl as the Store and the device read it, and checks that
// its tun2socks-service binary links the pinned tun2socks module with complete licenses.
func verify(specPath string, upstream Upstream, file string) error {
	spec, err := loadSpec(specPath)
	if err != nil {
		return err
	}
	zr, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer zr.Close()

	contents := map[string][]byte{}
	modes := map[string]fs.FileMode{}
	for _, f := range zr.File {
		if err := checkName(f.Name); err != nil {
			return err
		}
		if _, dup := contents[f.Name]; dup {
			return fmt.Errorf("%s appears twice", f.Name)
		}
		mode := f.Mode()
		if !mode.IsRegular() || mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			return fmt.Errorf("%s is not a plain regular file (%s)", f.Name, mode)
		}
		if f.Method != zip.Deflate && f.Method != zip.Store {
			return fmt.Errorf("%s uses compression method %d", f.Name, f.Method)
		}
		if f.Flags&0x1 != 0 || len(f.Extra) != 0 {
			return fmt.Errorf("%s is encrypted or has extra fields", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		contents[f.Name] = data
		modes[f.Name] = mode
	}

	var manifest Manifest
	raw, ok := contents["manifest.json"]
	if !ok {
		return fmt.Errorf("no manifest.json")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	if len(spec.Packages) != 1 {
		return fmt.Errorf("expected one package in %s", specPath)
	}
	want := spec.manifest(spec.Packages[0], manifest.Icon)
	if !reflect.DeepEqual(manifest, want) {
		return fmt.Errorf("manifest.json does not match %s:\n got %+v\nwant %+v", specPath, manifest, want)
	}
	if manifest.Schema != 2 || manifest.Kind != "service" {
		return fmt.Errorf("manifest.json must be schema 2 with kind service")
	}
	if filepath.Base(file) != packageName(manifest) {
		return fmt.Errorf("%s should be named %s", filepath.Base(file), packageName(manifest))
	}
	if manifest.Icon != "" {
		if _, ok := contents[manifest.Icon]; !ok {
			return fmt.Errorf("the icon %s is missing", manifest.Icon)
		}
	}

	if err := verifyChecksums(contents); err != nil {
		return err
	}

	binaries := map[string]*debug.BuildInfo{}
	entryData, ok := contents[manifest.Entry]
	if !ok {
		return fmt.Errorf("%s is missing", manifest.Entry)
	}
	if modes[manifest.Entry]&0o111 == 0 {
		return fmt.Errorf("%s is not executable", manifest.Entry)
	}
	if err := checkELF(entryData, manifest.Target); err != nil {
		return fmt.Errorf("%s: %w", manifest.Entry, err)
	}
	bi, err := buildinfo.Read(bytes.NewReader(entryData))
	if err != nil {
		return fmt.Errorf("%s: %w", manifest.Entry, err)
	}
	binaries[filepath.Base(manifest.Entry)] = bi

	if cli, ok := contents["bin/tun2socks"]; !ok || modes["bin/tun2socks"]&0o111 == 0 || !bytes.HasPrefix(cli, []byte("#!/bin/sh\n")) {
		return fmt.Errorf("bin/tun2socks is missing, not executable or not a shell script")
	}
	if manifest.Settings != "bin/tun2socks-settings" {
		return fmt.Errorf("the settings program is %q, not bin/tun2socks-settings", manifest.Settings)
	}
	if data, ok := contents[manifest.Settings]; !ok || modes[manifest.Settings]&0o111 == 0 {
		return fmt.Errorf("%s is missing or not executable", manifest.Settings)
	} else if err := checkRuntimeELF(data, manifest.Target); err != nil {
		return fmt.Errorf("%s: %w", manifest.Settings, err)
	}

	if err := verifyServiceBinary(bi, upstream); err != nil {
		return fmt.Errorf("%s: %w", manifest.Entry, err)
	}

	list, err := components(binaries)
	if err != nil {
		return err
	}
	for _, c := range list {
		found := false
		for name := range contents {
			if strings.HasPrefix(name, c.Dir+"/") && isLicenseFile(filepath.Base(name)) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("no license file for %s@%s in %s", c.Path, c.Version, c.Dir)
		}
	}
	for _, name := range []string{
		"licenses/README.md",
		"licenses/go/LICENSE",
		"licenses/go/PATENTS",
		"licenses/github.com/gizlet/tun2socks/LICENSE",
		"licenses/github.com/gizlet/tun2socks/NOTICE.md",
		"licenses/rust/LICENSE-MIT.txt",
		"licenses/rust/LICENSE-APACHE.txt",
		"licenses/zig/LICENSE",
		"licenses/zig/libunwind/LICENSE.TXT",
		"licenses/fonts/Inter/LICENSE.txt",
		"licenses/fonts/DroidSansFallback/LICENSE.txt",
		"licenses/fonts/SpaceGrotesk/LICENSE.txt",
	} {
		if _, ok := contents[name]; !ok {
			return fmt.Errorf("%s is missing", name)
		}
	}
	return verifyIndex(string(contents["licenses/README.md"]), contents)
}

func verifyServiceBinary(bi *debug.BuildInfo, upstream Upstream) error {
	if bi.GoVersion != "go"+upstream.GoVersion {
		return fmt.Errorf("built with %s, not go%s", bi.GoVersion, upstream.GoVersion)
	}
	if bi.Main.Path != "github.com/gizlet/tun2socks" {
		return fmt.Errorf("main module is %s, not github.com/gizlet/tun2socks", bi.Main.Path)
	}
	if setting(bi, "CGO_ENABLED") != "0" || setting(bi, "-trimpath") != "true" {
		return fmt.Errorf("was not built with CGO_ENABLED=0 and -trimpath")
	}
	if setting(bi, "GOOS") != "linux" || setting(bi, "GOARCH") != "arm64" {
		return fmt.Errorf("built for %s/%s, not linux/arm64", setting(bi, "GOOS"), setting(bi, "GOARCH"))
	}
	if fips := setting(bi, "GOFIPS140"); (fips != "" && fips != "off") || setting(bi, "GOEXPERIMENT") != "" {
		return fmt.Errorf("built with GOFIPS140=%q GOEXPERIMENT=%q; build with neither", fips, setting(bi, "GOEXPERIMENT"))
	}
	foundTun2Socks := false
	for _, dep := range bi.Deps {
		if dep.Path == "github.com/xjasonlyu/tun2socks/v2" {
			if dep.Version != upstream.Tun2SocksVersion {
				return fmt.Errorf("links tun2socks %s, not pinned %s", dep.Version, upstream.Tun2SocksVersion)
			}
			foundTun2Socks = true
			break
		}
	}
	if !foundTun2Socks {
		return fmt.Errorf("does not link github.com/xjasonlyu/tun2socks/v2@%s", upstream.Tun2SocksVersion)
	}
	return nil
}

func verifyIndex(index string, contents map[string][]byte) error {
	crates := 0
	for _, line := range strings.Split(index, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 5 || !strings.HasPrefix(line, "| ") || strings.TrimSpace(cells[0]) == "Component" || strings.HasPrefix(strings.TrimSpace(cells[0]), "---") {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(cells[0]), "crates.io/") {
			crates++
		}
		for _, f := range strings.Split(cells[4], ",") {
			if f = strings.TrimSpace(f); f != "" {
				if _, ok := contents["licenses/"+f]; !ok {
					return fmt.Errorf("licenses/README.md names licenses/%s, which is not in the package", f)
				}
			}
		}
	}
	if crates == 0 {
		return fmt.Errorf("licenses/README.md lists none of the settings program's crates")
	}
	return nil
}

func verifyChecksums(contents map[string][]byte) error {
	sums, ok := contents["CHECKSUMS"]
	if !ok {
		return fmt.Errorf("no CHECKSUMS")
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			return fmt.Errorf("CHECKSUMS: bad line %q", line)
		}
		data, exists := contents[name]
		if !exists || name == "CHECKSUMS" {
			return fmt.Errorf("CHECKSUMS lists %s, which is not in the package", name)
		}
		if listed[name] {
			return fmt.Errorf("CHECKSUMS lists %s twice", name)
		}
		listed[name] = true
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != sum {
			return fmt.Errorf("CHECKSUMS: %s does not match", name)
		}
	}
	for name := range contents {
		if name != "CHECKSUMS" && !listed[name] {
			return fmt.Errorf("CHECKSUMS does not list %s", name)
		}
	}
	return nil
}

func setting(bi *debug.BuildInfo, key string) string {
	for _, s := range bi.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return ""
}
