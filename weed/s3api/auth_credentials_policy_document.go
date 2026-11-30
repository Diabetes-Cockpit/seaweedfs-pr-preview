package s3api

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/seaweedfs/seaweedfs/weed/pb/iam_pb"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// normalizeAdvancedIAMPolicies rewrites policies written in the advanced IAM
// form ({"name": ..., "document": {...}}) into the S3 config form
// ({"name": ..., "content": "{...}"}).
//
// The advanced IAM file given by -s3.iam.config is also parsed as the S3
// identity config when no -s3.config is given, and protojson drops the unknown
// "document" field. That leaves a policy with empty content, which fails every
// later parse and takes the whole runtime policy sync down with it.
func normalizeAdvancedIAMPolicies(configContent []byte) []byte {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(configContent, &root); err != nil {
		return configContent
	}
	rawPolicies, found := root["policies"]
	if !found {
		return configContent
	}
	var policies []map[string]json.RawMessage
	if err := json.Unmarshal(rawPolicies, &policies); err != nil {
		return configContent
	}

	rewritten := false
	for _, policy := range policies {
		if !convertsDocument(policy) {
			continue
		}
		document := policy["document"]
		// A document already written as a JSON string is the content verbatim;
		// an inline object becomes the JSON encoding of its own bytes. Nothing
		// is mutated until the content is in hand, so a failure leaves the
		// policy as it was rather than stripping its only definition.
		content := document
		if !isJSONString(document) {
			encoded, err := json.Marshal(string(document))
			if err != nil {
				continue
			}
			content = encoded
		}
		delete(policy, "document")
		policy["content"] = content
		rewritten = true
	}
	if !rewritten {
		return configContent
	}

	encodedPolicies, err := json.Marshal(policies)
	if err != nil {
		return configContent
	}
	root["policies"] = encodedPolicies
	normalized, err := json.Marshal(root)
	if err != nil {
		return configContent
	}
	return normalized
}

// normalizedPoliciesInPlace returns a copy of configContent that parses as
// normalizeAdvancedIAMPolicies(configContent) does but keeps every line and
// column of configContent, so a parse error can say where it is in the file.
// What the rewrite drops or re-encodes is blanked rune for rune instead.
func normalizedPoliciesInPlace(configContent []byte) []byte {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(configContent, &root); err != nil {
		return configContent
	}
	var policies []map[string]json.RawMessage
	if err := json.Unmarshal(root["policies"], &policies); err != nil {
		return configContent
	}
	members, ok := jsonMembers(configContent, [2]int{0, len(configContent)})
	if !ok {
		return configContent
	}

	var blanks []jsonBlank
	rewritten := false
	last := lastOfEachName(members)
	for i, member := range members {
		switch {
		case last[member.name] != i:
			blanks = append(blanks, member.blank()...)
		case member.name == "policies":
			elements, ok := jsonElements(configContent, member.value)
			if !ok || len(elements) != len(policies) {
				return configContent
			}
			for j, element := range elements {
				policyMembers, isObject := jsonMembers(configContent, element)
				if !isObject {
					continue
				}
				converts := convertsDocument(policies[j])
				rewritten = rewritten || converts
				policyLast := lastOfEachName(policyMembers)
				for k, policyMember := range policyMembers {
					switch {
					case policyLast[policyMember.name] != k,
						converts && policyMember.name == "document" && !isJSONString(policies[j]["document"]):
						blanks = append(blanks, policyMember.blank()...)
					case !knownField(policyFields, policyMember.name):
						blanks = append(blanks, jsonBlank{policyMember.key, true})
					}
				}
			}
		case !knownField(configFields, member.name):
			blanks = append(blanks, jsonBlank{member.key, true})
		}
	}
	if !rewritten {
		return configContent
	}
	return blankJSON(configContent, blanks)
}

var (
	configFields = (&iam_pb.S3ApiConfiguration{}).ProtoReflect().Descriptor().Fields()
	policyFields = (&iam_pb.Policy{}).ProtoReflect().Descriptor().Fields()
)

// knownField reports whether protojson does more with name than skip it, which
// for a bracketed name is to reject any extension it finds.
func knownField(fields protoreflect.FieldDescriptors, name string) bool {
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		_, err := protoregistry.GlobalTypes.FindExtensionByName(protoreflect.FullName(name[1 : len(name)-1]))
		return err != protoregistry.NotFound
	}
	return fields.ByJSONName(name) != nil || fields.ByTextName(name) != nil
}

type jsonMember struct {
	name       string
	key, value [2]int
}

type jsonBlank struct {
	span [2]int
	key  bool
}

func (m jsonMember) blank() []jsonBlank {
	return []jsonBlank{{m.key, true}, {m.value, false}}
}

func lastOfEachName(members []jsonMember) map[string]int {
	last := make(map[string]int, len(members))
	for i, member := range members {
		last[member.name] = i
	}
	return last
}

// jsonMembers lists the members of the object at span, with offsets into content.
func jsonMembers(content []byte, span [2]int) ([]jsonMember, bool) {
	decoder := json.NewDecoder(bytes.NewReader(content[span[0]:span[1]]))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	var members []jsonMember
	for decoder.More() {
		keyFrom := span[0] + int(decoder.InputOffset())
		token, err := decoder.Token()
		name, isName := token.(string)
		if err != nil || !isName {
			return nil, false
		}
		keyTo := span[0] + int(decoder.InputOffset())
		for keyFrom < keyTo && content[keyFrom] != '"' {
			keyFrom++
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		valueTo := span[0] + int(decoder.InputOffset())
		members = append(members, jsonMember{name, [2]int{keyFrom, keyTo}, [2]int{valueTo - len(value), valueTo}})
	}
	return members, true
}

// jsonElements lists the spans of the elements of the array at span.
func jsonElements(content []byte, span [2]int) ([][2]int, bool) {
	decoder := json.NewDecoder(bytes.NewReader(content[span[0]:span[1]]))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return nil, false
	}
	var elements [][2]int
	for decoder.More() {
		var element json.RawMessage
		if err := decoder.Decode(&element); err != nil {
			return nil, false
		}
		elementTo := span[0] + int(decoder.InputOffset())
		elements = append(elements, [2]int{elementTo - len(element), elementTo})
	}
	return elements, true
}

// blankJSON replaces each span one rune for one byte, keeping newlines, as
// protojson counts lines by newline and columns by rune. A key becomes a quoted
// run of underscores, which no field is named, and a value becomes 0.
func blankJSON(content []byte, blanks []jsonBlank) []byte {
	sort.Slice(blanks, func(i, j int) bool { return blanks[i].span[0] < blanks[j].span[0] })
	var blanked bytes.Buffer
	at := 0
	for _, blank := range blanks {
		blanked.Write(content[at:blank.span[0]])
		first, fill, last := byte('0'), byte(' '), byte(' ')
		if blank.key {
			first, fill, last = '"', '_', '"'
		}
		for i := blank.span[0]; i < blank.span[1]; {
			r, size := utf8.DecodeRune(content[i:])
			switch {
			case r == '\n':
				blanked.WriteByte('\n')
			case i == blank.span[0]:
				blanked.WriteByte(first)
			case i+size == blank.span[1]:
				blanked.WriteByte(last)
			default:
				blanked.WriteByte(fill)
			}
			i += size
		}
		at = blank.span[1]
	}
	blanked.Write(content[at:])
	return blanked.Bytes()
}

func convertsDocument(policy map[string]json.RawMessage) bool {
	_, hasDocument := policy["document"]
	return hasDocument && !hasPolicyContent(policy)
}

func hasPolicyContent(policy map[string]json.RawMessage) bool {
	raw, found := policy["content"]
	if !found {
		return false
	}
	var content string
	if err := json.Unmarshal(raw, &content); err != nil {
		// Not a string: leave whatever it is for the proto parser to reject.
		return true
	}
	return strings.TrimSpace(content) != ""
}

func isJSONString(raw json.RawMessage) bool {
	var s string
	return json.Unmarshal(raw, &s) == nil
}
