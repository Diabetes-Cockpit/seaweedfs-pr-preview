package s3api

import (
	"regexp"
	"strings"
	"testing"

	"github.com/seaweedfs/seaweedfs/weed/pb/iam_pb"
)

func TestConfigThatIsNotJSONKeepsKeyMaterialOutOfTheError(t *testing.T) {
	s3a := newTestS3ApiServerWithMemoryIAM(t, []*iam_pb.Identity{})
	const material = "fa0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	// A template that doesn't quote the material leaves a file that isn't JSON.
	err := s3a.iam.loadS3ApiConfigurationFromFile(writeTempIamConfig(t, `{"kms": {"providers": {"local": {"type": "local", "keys": [{"key_id": "a", "key_material": `+material+`}]}}}}`))
	if err == nil {
		t.Fatal("a file that isn't JSON was accepted")
	}
	if !regexp.MustCompile(`: invalid configuration at line \d+, column \d+$`).MatchString(err.Error()) || strings.Contains(err.Error(), material[:4]) {
		t.Fatalf("the error says more than where it is: %v", err)
	}
}
