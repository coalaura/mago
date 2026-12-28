package arm64

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
)

type manifestProperty struct {
	Name  string `asn1:"ia5"`
	Value asn1.RawValue
}

type manifestBody struct {
	Magic   string `asn1:"ia5"`
	Version int
	Body    asn1.RawValue
}

type manifestIdentityField struct {
	name  string
	value uint64
}

func ticketIdentity(ticket []byte, ecid uint64) (string, bool) {
	var manifest manifestBody

	rest, err := asn1.Unmarshal(ticket, &manifest)
	if err != nil || len(rest) != 0 || manifest.Magic != "IM4M" {
		return "unrecognized IM4M", false
	}

	body, _ := manifestField(manifest.Body, "MANB")

	properties, ok := manifestField(body, "MANP")
	if !ok {
		return "missing IM4M identity", false
	}

	expected := [...]manifestIdentityField{
		{name: "ECID", value: ecid},
		{name: "CHIP", value: 0xfe00},
		{name: "BORD", value: 0x20},
		{name: "SDOM", value: 1},
	}
	matches := true
	fields := make([]string, 0, len(expected))

	for _, field := range expected {
		var number *big.Int

		value, present := manifestField(properties, field.name)
		_, err := asn1.Unmarshal(value.FullBytes, &number)
		state := "unknown"

		if present && err == nil && number != nil && number.IsUint64() {
			state = "mismatch"

			if number.Uint64() == field.value {
				state = "match"
			}
		}

		matches = matches && state == "match"
		fields = append(fields, fmt.Sprintf("%s=%s", field.name, state))
	}

	return strings.Join(fields, " "), matches
}

func ticketIdentitySummary(ticket []byte, ecid uint64) string {
	summary, _ := ticketIdentity(ticket, ecid)

	return summary
}

// Read just the named, private four-character tags inside the signed
// manifest body. Don't search certificates, signatures or opaque payloads.
// The firmware remains responsible for authenticating these properties.
func manifestField(set asn1.RawValue, name string) (asn1.RawValue, bool) {
	var empty asn1.RawValue

	if len(name) != 4 || set.Class != asn1.ClassUniversal || set.Tag != asn1.TagSet || !set.IsCompound {
		return empty, false
	}

	tag := int(binary.BigEndian.Uint32([]byte(name)))

	var match asn1.RawValue

	for data := set.Bytes; len(data) > 0; {
		var item asn1.RawValue

		rest, err := asn1.Unmarshal(data, &item)
		if err != nil {
			return empty, false
		}

		data = rest

		if item.Class != asn1.ClassPrivate || item.Tag != tag {
			continue
		}

		var field manifestProperty

		tail, err := asn1.Unmarshal(item.Bytes, &field)
		if !item.IsCompound || err != nil || len(tail) != 0 || field.Name != name || match.FullBytes != nil {
			return empty, false
		}

		match = field.Value
	}

	return match, match.FullBytes != nil
}
