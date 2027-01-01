package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"testing"
)

func tinyELF(machine uint16, progType uint32) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	phnum := uint16(0)
	if progType != 0 {
		phnum = 1
	}
	binary.Write(&b, binary.LittleEndian, struct {
		Type, Machine                       uint16
		Version                             uint32
		Entry, Phoff, Shoff                 uint64
		Flags                               uint32
		Ehsize, Phentsize, Phnum, Shentsize uint16
		Shnum, Shstrndx                     uint16
	}{2, machine, 1, 0x400000, 64, 0, 0, 64, 56, phnum, 64, 0, 0})
	if progType != 0 {
		binary.Write(&b, binary.LittleEndian, struct {
			Type, Flags                             uint32
			Off, Vaddr, Paddr, Filesz, Memsz, Align uint64
		}{Type: progType})
	}
	return b.Bytes()
}

func writeFile(t *testing.T, name string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, mode); err != nil {
		t.Fatal(err)
	}
}

const testSpec = `id = "io.gizlet.example"
name = "Example"
version = "1.2.3"
kind = "service"
icon = "store/icon.png"

[[packages]]
target = "aarch64-unknown-linux-gnu"
tier = "lite"
entry = "bin/example"
capabilities = ["CAP_NET_ADMIN"]
`

func stageExample(t *testing.T, root string) (spec, stage string) {
	spec = filepath.Join(root, "gizlet.toml")
	writeFile(t, spec, []byte(testSpec), 0o644)
	writeFile(t, filepath.Join(root, "store/icon.png"), []byte("png"), 0o644)
	stage = filepath.Join(root, "stage")
	writeFile(t, filepath.Join(stage, "bin/example"), tinyELF(183, 0), 0o700)
	writeFile(t, filepath.Join(stage, "licenses/LICENSE"), []byte("text"), 0o600)
	return spec, stage
}

func TestPackIsReproducibleAndIncludesCapabilities(t *testing.T) {
	var packages [][]byte
	for range 2 {
		root := t.TempDir()
		spec, stage := stageExample(t, root)
		out, err := pack(spec, stage, root)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(out) != "io.gizlet.example-1.2.3-aarch64-unknown-linux-gnu-lite.gzl" {
			t.Errorf("package name %s", filepath.Base(out))
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		packages = append(packages, data)
	}
	if !bytes.Equal(packages[0], packages[1]) {
		t.Fatal("two packs of the same files differ")
	}
	zr, err := zip.NewReader(bytes.NewReader(packages[0]), int64(len(packages[0])))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	contents := map[string][]byte{}
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, _ := f.Open()
		var buf bytes.Buffer
		buf.ReadFrom(rc)
		rc.Close()
		contents[f.Name] = buf.Bytes()
	}
	if got := strings.Join(names, " "); got != "bin/example icon.png licenses/LICENSE manifest.json CHECKSUMS" {
		t.Errorf("entries = %s", got)
	}
	wantManifest := `{
  "schema": 2,
  "kind": "service",
  "id": "io.gizlet.example",
  "name": "Example",
  "version": "1.2.3",
  "runtime": 1,
  "target": "aarch64-unknown-linux-gnu",
  "tier": "lite",
  "entry": "bin/example",
  "capabilities": [
    "CAP_NET_ADMIN"
  ],
  "icon": "icon.png"
}
`
	if string(contents["manifest.json"]) != wantManifest {
		t.Errorf("manifest.json =\n%s\nwant:\n%s", contents["manifest.json"], wantManifest)
	}
	if err := verifyChecksums(contents); err != nil {
		t.Error(err)
	}
}

func TestLoadSpecAndCapabilitiesValidation(t *testing.T) {
	spec, err := loadSpec("../../gizlet.toml")
	if err != nil {
		t.Fatal(err)
	}
	if spec.ID != "io.gizlet.tun2socks" || spec.Kind != "service" || len(spec.Packages) != 1 ||
		spec.Packages[0].Entry != "bin/tun2socks-service" ||
		spec.Packages[0].Settings != "bin/tun2socks-settings" ||
		!slices.Equal(spec.Packages[0].Capabilities, []string{"CAP_NET_ADMIN"}) {
		t.Errorf("gizlet.toml: %+v", spec)
	}
	for name, text := range map[string]string{
		"unknown key":      testSpec + "colour = \"#ffffff\"\n",
		"service category": strings.Replace(testSpec, `kind = "service"`, "kind = \"service\"\ncategory = \"app\"", 1),
		"disallowed cap":   strings.Replace(testSpec, `["CAP_NET_ADMIN"]`, `["CAP_SYS_ADMIN"]`, 1),
		"lowercase cap":    strings.Replace(testSpec, `["CAP_NET_ADMIN"]`, `["cap_net_admin"]`, 1),
		"duplicate cap":    strings.Replace(testSpec, `["CAP_NET_ADMIN"]`, `["CAP_NET_ADMIN", "CAP_NET_ADMIN"]`, 1),
		"app capabilities": strings.Replace(testSpec, `kind = "service"`, `kind = "app"`, 1),
	} {
		file := filepath.Join(t.TempDir(), "gizlet.toml")
		writeFile(t, file, []byte(text), 0o644)
		if _, err := loadSpec(file); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

const (
	mitText = "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
	bsdText = "Redistribution and use in source and binary forms, with or without modification.\nNeither the name of the copyright holder nor the names\n"
)

func TestCollectLicensesAndCrates(t *testing.T) {
	root := t.TempDir()
	goroot := filepath.Join(root, "go")
	writeFile(t, filepath.Join(goroot, "VERSION"), []byte("go1.27.4\n"), 0o644)
	writeFile(t, filepath.Join(goroot, "LICENSE"), []byte(bsdText), 0o644)
	mainDir := filepath.Join(root, "main")
	writeFile(t, filepath.Join(mainDir, "LICENSE"), []byte(mitText), 0o644)
	modcache := filepath.Join(root, "mod")
	dep := filepath.Join(modcache, "example.com/!upper/dep@v1.2.3")
	writeFile(t, filepath.Join(dep, "LICENSE"), []byte(mitText), 0o644)

	bi := &debug.BuildInfo{
		GoVersion: "go1.27.4",
		Main:      debug.Module{Path: "github.com/gizlet/tun2socks", Version: "(devel)"},
		Deps:      []*debug.Module{{Path: "example.com/Upper/dep", Version: "v1.2.3"}},
	}
	stage := filepath.Join(root, "stage")
	list, err := collectLicenses(stage, map[string]*debug.BuildInfo{"prog": bi}, licenseSources{
		goroot: goroot, modcache: modcache, modules: map[string]string{"github.com/gizlet/tun2socks": mainDir},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("got %d components, want 3", len(list))
	}

	// Verify Cargo metadata normal-dependency traversal.
	dir := t.TempDir()
	registry := "registry+https://github.com/rust-lang/crates.io-index"
	for _, name := range []string{"linked", "builder"} {
		writeFile(t, filepath.Join(dir, name, "Cargo.toml"), []byte("[package]"), 0o644)
		writeFile(t, filepath.Join(dir, name, "LICENSE-MIT"), []byte(mitText), 0o644)
	}
	meta := &cargoMetadata{}
	for _, name := range []string{"linked", "builder"} {
		meta.Packages = append(meta.Packages, struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Version      string `json:"version"`
			ManifestPath string `json:"manifest_path"`
			Source       *string
		}{ID: name, Name: name, Version: "1.0.0", ManifestPath: filepath.Join(dir, name, "Cargo.toml"), Source: &registry})
	}
	_ = json.Unmarshal([]byte(`{"root":"root","nodes":[{"id":"root","deps":[{"pkg":"linked","dep_kinds":[{"kind":null}]},{"pkg":"builder","dep_kinds":[{"kind":"build"}]}]}]}`), &meta.Resolve)
	cr, err := crates(meta, "tun2socks-settings")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, c := range cr {
		paths = append(paths, c.Path)
	}
	sort.Strings(paths)
	if !slices.Equal(paths, []string{"crates.io/linked"}) {
		t.Fatalf("crates = %v, want [crates.io/linked]", paths)
	}
}
