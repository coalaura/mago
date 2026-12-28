package arm64

import (
	"bytes"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/coalaura/mago/internal/host"
)

// Pin the entire initial HUFA header area, including padding and empty headers.
// Repair only supports the layout before any system updates.
const initialBootHeaders = "e85d414c2e58b4ae2680ecaf09696f29e885bd03e6bf5973ece2188852acc5a9"

type diskImage4 struct {
	Magic    string `asn1:"ia5"`
	Payload  asn1.RawValue
	Manifest asn1.RawValue
	Restore  asn1.RawValue
}

type bootImage struct {
	diskImage4
	nonce [8]byte
}

type bootSlot struct {
	images [len(bootComponents)]bootImage
	size   int
}

type restoreInfo struct {
	Magic      string `asn1:"ia5"`
	Properties asn1.RawValue
}

func (slot *bootSlot) needsRepair() (bool, error) {
	image := &slot.images[0]
	hash, _ := ticketNonce(image.Manifest.Bytes)

	if hash == bootNonceHash(image.nonce) {
		return false, nil
	}

	if image.nonce != [8]byte{} {
		return false, errors.New("refusing to replace a nonzero, mismatched LLB nonce")
	}

	return true, nil
}

func (slot *bootSlot) personalize(ticket []byte, nonce [8]byte, ecid uint64) ([]byte, error) {
	_, matches := ticketIdentity(ticket, ecid)
	if !matches {
		return nil, errors.New("replacement ticket identity mismatch")
	}

	hash, ok := ticketNonce(ticket)
	if !ok || hash != bootNonceHash(nonce) {
		return nil, errors.New("replacement ticket boot nonce mismatch")
	}

	var manifest manifestBody

	_, err := asn1.Unmarshal(ticket, &manifest)
	if err != nil {
		return nil, err
	}

	body, _ := manifestField(manifest.Body, "MANB")

	info, err := nonceInfo(nonce)
	if err != nil {
		return nil, err
	}

	payload := make([]byte, 0, slot.size)

	for index, component := range bootComponents {
		image := slot.images[index].diskImage4
		properties, _ := manifestField(body, component.kind)

		value, _ := manifestField(properties, "DGST")
		digest := sha512.Sum384(image.Payload.FullBytes)

		if !isBootOctetString(value, len(digest)) || !bytes.Equal(value.Bytes, digest[:]) {
			return nil, fmt.Errorf("ticket does not cover %s", component.kind)
		}

		image.Manifest.FullBytes = nil
		image.Manifest.Bytes = ticket
		image.Restore.FullBytes = nil
		image.Restore.Bytes = info

		raw, err := asn1.Marshal(image)
		if err != nil {
			return nil, err
		}

		payload = append(payload, raw...)
	}

	if len(payload) > bootSlotSize {
		return nil, errors.New("replacement images exceed boot slot")
	}

	return payload, nil
}

func readBootSlot(aux []byte, ecid uint64) (bootSlot, error) {
	var slot bootSlot

	if len(aux) < bootHeaderArea+bootSlotSize || host.Digest(aux[:bootHeaderArea]) != initialBootHeaders {
		return slot, errors.New("repair requires an initial single-slot VMApple AUX")
	}

	data := aux[bootHeaderArea : bootHeaderArea+bootSlotSize]

	for index, component := range bootComponents {
		var item asn1.RawValue

		rest, err := asn1.Unmarshal(data, &item)
		if err != nil {
			return slot, fmt.Errorf("reading %s: %w", component.kind, err)
		}

		image, err := parseBootImage(item.FullBytes)
		if err != nil {
			return slot, fmt.Errorf("decoding %s: %w", component.kind, err)
		}

		if host.Digest(image.Payload.FullBytes) != component.digest {
			return slot, fmt.Errorf("%s is not the pinned %s payload", component.kind, IPSWBuild)
		}

		slot.images[index] = image
		slot.size += len(item.FullBytes)
		data = rest
	}

	ticket := slot.images[0].Manifest.Bytes
	if !bytes.Equal(ticket, slot.images[1].Manifest.Bytes) {
		return slot, errors.New("inconsistent LLB and logo tickets")
	}

	_, matches := ticketIdentity(ticket, ecid)
	if !matches {
		return slot, errors.New("AUX ticket does not match this VM")
	}

	_, ok := ticketNonce(ticket)
	if !ok {
		return slot, errors.New("missing ticket boot nonce hash")
	}

	return slot, nil
}

func parseBootImage(raw []byte) (bootImage, error) {
	var image bootImage

	tail, err := asn1.Unmarshal(raw, &image.diskImage4)
	if err != nil || len(tail) != 0 || image.Magic != "IMG4" {
		return image, errors.New("invalid disk IMG4")
	}

	fields := [...]asn1.RawValue{image.Manifest, image.Restore}

	for tag, field := range fields {
		if field.Class != asn1.ClassContextSpecific || field.Tag != tag || !field.IsCompound {
			return image, errors.New("invalid IMG4 context")
		}
	}

	var restore restoreInfo

	tail, err = asn1.Unmarshal(image.Restore.Bytes, &restore)
	if err != nil || len(tail) != 0 || restore.Magic != "IM4R" {
		return image, errors.New("invalid IM4R")
	}

	value, ok := manifestField(restore.Properties, "BNCN")
	if !ok || !isBootOctetString(value, len(image.nonce)) {
		return image, errors.New("invalid BNCN")
	}

	image.nonce = [8]byte(value.Bytes)

	// Go's ASN.1 decoder silently ignores extra fields. Require exact framing before rewriting.
	info, err := nonceInfo(image.nonce)
	if err != nil || !bytes.Equal(image.Restore.Bytes, info) {
		return image, errors.New("unexpected IM4R layout")
	}

	canonical, err := asn1.Marshal(image.diskImage4)
	if err != nil || !bytes.Equal(canonical, raw) {
		return image, errors.New("unexpected IMG4 layout")
	}

	return image, nil
}

// VMApple stores an eight-byte BNCN in the unsigned IM4R. The signed
// IM4M binds it through the first 32 bytes of SHA-384 (not SHA-512/256).
func bootNonceHash(nonce [8]byte) [32]byte {
	digest := sha512.Sum384(nonce[:])

	return [32]byte(digest[:32])
}

func ticketNonce(ticket []byte) ([32]byte, bool) {
	var manifest manifestBody

	tail, err := asn1.Unmarshal(ticket, &manifest)
	if err != nil || len(tail) != 0 || manifest.Magic != "IM4M" || manifest.Version != 0 {
		return [32]byte{}, false
	}

	body, _ := manifestField(manifest.Body, "MANB")
	properties, _ := manifestField(body, "MANP")

	nonce, ok := manifestField(properties, "BNCH")
	if !ok || !isBootOctetString(nonce, 32) {
		return [32]byte{}, false
	}

	return [32]byte(nonce.Bytes), true
}

func nonceInfo(nonce [8]byte) ([]byte, error) {
	property, err := asn1.Marshal(manifestProperty{
		Name:  "BNCN",
		Value: asn1.RawValue{Tag: asn1.TagOctetString, Bytes: nonce[:]},
	})

	if err != nil {
		return nil, err
	}

	field, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassPrivate,
		Tag:        int(binary.BigEndian.Uint32([]byte("BNCN"))),
		IsCompound: true,
		Bytes:      property,
	})

	if err != nil {
		return nil, err
	}

	return asn1.Marshal(restoreInfo{
		Magic:      "IM4R",
		Properties: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: field},
	})
}

func isBootOctetString(value asn1.RawValue, size int) bool {
	return value.Class == asn1.ClassUniversal && value.Tag == asn1.TagOctetString && !value.IsCompound && len(value.Bytes) == size
}
