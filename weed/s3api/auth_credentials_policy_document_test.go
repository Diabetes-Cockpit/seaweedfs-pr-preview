package s3api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/pb/iam_pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// The advanced IAM file doubles as the S3 identity config when only
// -s3.iam.config is given, so its "document" policies must survive the parse.
func TestLoadAdvancedIAMConfigPolicyDocument(t *testing.T) {
	config := []byte(`{
  "sts": {"issuer": "seaweedfs-sts"},
  "policies": [
    {
      "name": "ClientPolicy",
      "document": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": ["*"]}]
      }
    }
  ]
}`)

	parsed := &iam_pb.S3ApiConfiguration{}
	require.NoError(t, filer.ParseS3ConfigurationFromBytes(normalizeAdvancedIAMPolicies(config), parsed))
	require.Len(t, parsed.Policies, 1)
	require.Equal(t, "ClientPolicy", parsed.Policies[0].Name)

	var document map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(parsed.Policies[0].Content), &document))
	require.Equal(t, "2012-10-17", document["Version"])
}

func TestNormalizeAdvancedIAMPolicies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  string
		content string
	}{
		{
			name:    "document object",
			config:  `{"policies":[{"name":"p","document":{"Version":"2012-10-17"}}]}`,
			content: `{"Version":"2012-10-17"}`,
		},
		{
			name:    "document already encoded as a string",
			config:  `{"policies":[{"name":"p","document":"{\"Version\":\"2012-10-17\"}"}]}`,
			content: `{"Version":"2012-10-17"}`,
		},
		{
			name:    "content wins over document",
			config:  `{"policies":[{"name":"p","content":"{\"Version\":\"keep\"}","document":{"Version":"drop"}}]}`,
			content: `{"Version":"keep"}`,
		},
		{
			name:    "content only",
			config:  `{"policies":[{"name":"p","content":"{\"Version\":\"keep\"}"}]}`,
			content: `{"Version":"keep"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed := &iam_pb.S3ApiConfiguration{}
			require.NoError(t, filer.ParseS3ConfigurationFromBytes(normalizeAdvancedIAMPolicies([]byte(tc.config)), parsed))
			require.Len(t, parsed.Policies, 1)
			require.JSONEq(t, tc.content, parsed.Policies[0].Content)
		})
	}
}

// Anything that is not a policy list is handed to the proto parser untouched.
func TestNormalizeAdvancedIAMPoliciesLeavesOtherConfigsAlone(t *testing.T) {
	for _, config := range []string{
		`not json`,
		`{"identities":[{"name":"admin"}]}`,
		`{"policies":{"p":{"document":{}}}}`,
	} {
		require.Equal(t, config, string(normalizeAdvancedIAMPolicies([]byte(config))))
	}
}

func TestParseErrorPositionIsInTheFileAsWritten(t *testing.T) {
	const badSecret = `1234567890`
	identities := `
  "identities": [
    {"name": "a", "credentials": [{"accessKey": "AK", "secretKey": %s}]}
  ]
}`
	for name, policies := range map[string]string{
		"document":                       `{"name": "p", "document": {"Version": "2012-10-17", "Statement": []}}`,
		"byte that isn't UTF-8":          "{\"name\": \"p\", \"document\": {\"Resource\": \"\xe9t\xe9\"}}",
		"lone surrogate in a document":   `{"name": "p", "document": {"Resource": "\ud800"}}`,
		"duplicate name":                 `{"name": "old", "name": "p", "document": {}}`,
		"empty content replaced":         `{"name": "p", "content": "", "document": {}}`,
		"null content replaced":          `{"name": "p", "content": null, "document": {}}`,
		"multibyte runes before it":      `{"document": {"Resource": "ééé"}, "name": "p"}, {"document": "{}", "name": %s}`,
		"unknown key that isn't UTF-8":   "{\"name\": \"p\", \"document\": {}, \"\xe9\": 1}",
		"earlier policies":               `{"name": 1}], "policies": [{"name": "p", "document": {}}`,
		"root key that isn't UTF-8":      "{\"name\": \"p\", \"document\": {}}], \"\xe9\": 1, \"accounts\": [",
		"bracketed key that isn't UTF-8": "{\"name\": \"p\", \"document\": {}}], \"[\xe9]\": 1, \"accounts\": [",
	} {
		config := "{\n  \"groups\": 5,\n  \"groups\": [],\n  \"policies\": [\n    " + policies + "\n  ],"
		field := "secretKey"
		if !strings.Contains(policies, "%s") {
			config += identities
		} else {
			config += strings.Replace(identities, "%s", `"S"`, 1)
			field = "name"
		}

		_, err := parseS3ApiConfiguration([]byte(strings.Replace(config, "%s", `"S"`, 1)), true)
		require.NoError(t, err, name)

		bad := strings.Replace(config, "%s", badSecret, 1)
		before := bad[:strings.Index(bad, badSecret)]
		line := strings.Count(before, "\n") + 1
		column := utf8.RuneCountInString(before[strings.LastIndex(before, "\n")+1:]) + 1
		_, err = parseS3ApiConfiguration([]byte(bad), true)
		require.EqualError(t, err, fmt.Sprintf("unmarshal error: invalid configuration at line %d, column %d: invalid value for string field %s", line, column, field), name)
	}
}

func TestParseErrorPositionIsWhereTheFirstErrorIs(t *testing.T) {
	var extension string
	protoregistry.GlobalTypes.RangeExtensions(func(extensionType protoreflect.ExtensionType) bool {
		extension = string(extensionType.TypeDescriptor().FullName())
		return false
	})
	require.NotEmpty(t, extension)
	for name, tc := range map[string]struct{ config, want string }{
		"string document kept as the content": {"{\n  \"policies\": [\n    {\"name\": \"p\", \"document\": {}},\n    {\"name\": \"q\", \"document\": \"\xe9t\xe9\"}\n  ]\n}", "line 4, column 31"},
		"extension key":                       {"{\n  \"policies\": [{\"name\": \"p\", \"document\": {}}],\n  \"[" + extension + "]\": 1\n}", "line 3, column 3"},
		"document of a policy with content":   {"{\n\"policies\": [{\"name\": \"p\", \"document\": {}},\n{\"name\": \"q\", \"content\": \"{}\", \"document\": {\"Resource\": \"\\ud800\", \"x\": 1}}]}", "line 3, column 57"},
		"proto field name":                    {"{\n\"policies\": [{\"name\": \"p\", \"document\": {}}],\n\"service_accounts\": 5}", "line 3, column 21"},
		"name that isn't an extension":        {"{\n\"policies\": [{\"name\": \"p\", \"document\": {}}],\n\"[iam_pb.Policy]\": 1}", "line 3, column 1"},
		"null policy":                         {"{\n  \"groups\": 5,\n  \"groups\": [],\n  \"policies\": [{\"name\": \"p\", \"document\": {}}, null]\n}", "line 4, column 47"},
		"lone surrogate at the end":           {`{"policies": [{"name": "p", "document": {}}], "identities": [{"name": "\ud800"}]}`, "line 1, column 71"},
		"duplicate key without a document":    {"{\n  \"groups\": 5,\n  \"groups\": [],\n  \"policies\": [{\"name\": 5, \"content\": \"{}\"}]\n}", "line 2, column 13"},
	} {
		_, err := parseS3ApiConfiguration([]byte(tc.config), true)
		require.EqualError(t, err, "unmarshal error: invalid configuration at "+tc.want, name)
	}
}
