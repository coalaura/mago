package arm64

import (
	"bytes"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

const bootPersonalizationECID = 355

func TestBootPersonalization(t *testing.T) {
	encode := func(value any) []byte {
		t.Helper()

		data, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	set := func(properties ...[]byte) asn1.RawValue {
		return asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(properties, nil)}
	}

	field := func(name string, value any) []byte {
		property := manifestProperty{Name: name, Value: asn1.RawValue{FullBytes: encode(value)}}

		return encode(asn1.RawValue{Class: asn1.ClassPrivate, Tag: int(binary.BigEndian.Uint32([]byte(name))), IsCompound: true, Bytes: encode(property)})
	}

	var (
		session restoreSession
		slot    bootSlot
	)

	session.newBootNonce()

	sum := sha512.Sum384(session.bootNonce[:])
	if !bytes.Equal(sum[:32], session.nonces.ap) {
		t.Fatal("incorrect VMApple ApNonce")
	}

	properties := set(field("ECID", bootPersonalizationECID), field("CHIP", 0xfe00), field("BORD", 0x20), field("SDOM", 1), field("BNCH", session.nonces.ap))
	body := [][]byte{field("MANP", properties)}

	restore, err := nonceInfo([8]byte{})
	if err != nil {
		t.Fatal(err)
	}

	for index, component := range bootComponents {
		payload := encode(im4p{"IM4P", component.kind, "1", []byte{1, 2, 3}})
		digest := sha512.Sum384(payload)

		body = append(body, field(component.kind, set(field("DGST", digest[:]))))
		slot.images[index].diskImage4 = diskImage4{
			Magic:    "IMG4",
			Payload:  asn1.RawValue{FullBytes: payload},
			Manifest: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
			Restore:  asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: restore},
		}
	}

	ticket := encode(manifestBody{Magic: "IM4M", Body: set(field("MANB", set(body...)))})

	for index := range slot.images {
		slot.images[index].Manifest.Bytes = ticket
	}

	needed, err := slot.needsRepair()
	if err != nil || !needed {
		t.Fatal(needed, err)
	}

	_, err = slot.personalize(ticket, session.bootNonce, bootPersonalizationECID+1)
	if err == nil {
		t.Fatal("accepted wrong ECID")
	}

	_, err = slot.personalize(ticket, [8]byte{}, bootPersonalizationECID)
	if err == nil {
		t.Fatal("accepted wrong nonce")
	}

	_, err = slot.personalize(ticket[:len(ticket)-1], session.bootNonce, bootPersonalizationECID)
	if err == nil {
		t.Fatal("accepted truncated ticket")
	}

	data, err := slot.personalize(ticket, session.bootNonce, bootPersonalizationECID)
	if err != nil {
		t.Fatal(err)
	}

	var repaired bootSlot

	for index := range repaired.images {
		var item asn1.RawValue

		data, err = asn1.Unmarshal(data, &item)
		if err != nil {
			t.Fatal(err)
		}

		image, err := parseBootImage(item.FullBytes)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(image.Manifest.Bytes, ticket) || image.nonce != session.bootNonce || !bytes.Equal(image.Payload.FullBytes, slot.images[index].Payload.FullBytes) {
			t.Fatal("incorrect Image4 contents")
		}

		repaired.images[index] = image
	}

	needed, err = repaired.needsRepair()
	if len(data) != 0 || err != nil || needed {
		t.Fatal("repair is not idempotent")
	}

	repaired.images[0].nonce = [8]byte{0x42}

	_, err = repaired.needsRepair()
	if err == nil {
		t.Fatal("would overwrite a nonzero mismatched nonce")
	}

	slot.images[1].Payload.FullBytes = []byte{0}

	_, err = slot.personalize(ticket, session.bootNonce, bootPersonalizationECID)
	if err == nil {
		t.Fatal("accepted incorrect logo digest")
	}
}

func TestCommitBootSlot(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "aux.img")
	before := bytes.Repeat([]byte{0x55}, bootHeaderArea+4096)

	err := os.WriteFile(name, before, 0600)
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	patch := []byte("new slot")

	err = commitBootSlot(file, before, patch)
	if err != nil {
		t.Fatal(err)
	}

	backups, err := filepath.Glob(filepath.Join(dir, "aux-before-boot-*.img"))
	if err != nil || len(backups) != 1 {
		t.Fatal(backups, err)
	}

	original, err := os.ReadFile(backups[0])
	if err != nil || !bytes.Equal(original, before) {
		t.Fatal("incomplete backup", err)
	}

	err = commitBootSlot(file, before, []byte("stale"))
	if err == nil {
		t.Fatal("accepted concurrent change")
	}

	expected := bytes.Clone(before)
	copy(expected[bootHeaderArea:], patch)

	result, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(result, expected) {
		t.Fatal("unexpected AUX contents", err)
	}
}
