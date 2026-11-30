package local

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/seaweedfs/seaweedfs/weed/kms"
	"github.com/seaweedfs/seaweedfs/weed/util"
	"github.com/spf13/viper"
)

type mapConfig map[string]interface{}

func (c mapConfig) Get(key string) interface{}               { return c[key] }
func (c mapConfig) GetString(key string) string              { s, _ := c[key].(string); return s }
func (c mapConfig) GetBool(key string) bool                  { b, _ := c[key].(bool); return b }
func (c mapConfig) GetInt(key string) int                    { i, _ := c[key].(int); return i }
func (c mapConfig) GetStringSlice(key string) []string       { return nil }
func (c mapConfig) SetDefault(key string, value interface{}) {}

const (
	keyA = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	keyB = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
)

var testContext = map[string]string{"aws:s3:arn": "arn:aws:s3:::bucket/object"}

func jsonConfig(t *testing.T, s string) mapConfig {
	t.Helper()
	s = strings.NewReplacer("KEY_A", keyA, "KEY_B", keyB).Replace(s)
	var c mapConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return c
}

func newProvider(t *testing.T, c mapConfig) kms.KMSProvider {
	t.Helper()
	p, err := NewLocalKMSProvider(c)
	if err != nil {
		t.Fatalf("NewLocalKMSProvider: %v", err)
	}
	return p
}

func wrap(t *testing.T, p kms.KMSProvider, keyID string) *kms.GenerateDataKeyResponse {
	t.Helper()
	resp, err := p.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{
		KeyID:             keyID,
		KeySpec:           kms.KeySpecAES256,
		EncryptionContext: testContext,
	})
	if err != nil {
		t.Fatalf("GenerateDataKey(%q): %v", keyID, err)
	}
	return resp
}

func hasCode(err error, code string) bool {
	var kmsErr *kms.KMSError
	return errors.As(err, &kmsErr) && kmsErr.Code == code
}

func unwrap(t *testing.T, p kms.KMSProvider, resp *kms.GenerateDataKeyResponse) []byte {
	t.Helper()
	out, err := p.Decrypt(context.Background(), &kms.DecryptRequest{
		CiphertextBlob:    resp.CiphertextBlob,
		EncryptionContext: testContext,
	})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	return out.Plaintext
}

func TestConfiguredKeySurvivesRestart(t *testing.T) {
	cfg := `{"keys": [{"key_id": "customer-a", "key_material": "KEY_A", "aliases": ["customer-a"]}]}`

	before := newProvider(t, jsonConfig(t, cfg))
	resp := wrap(t, before, "alias/customer-a")
	if resp.KeyID != "customer-a" {
		t.Fatalf("data key wrapped by %q, want customer-a", resp.KeyID)
	}
	plaintext := append([]byte(nil), resp.Plaintext...)
	before.Close()

	after := newProvider(t, jsonConfig(t, cfg))
	if got := unwrap(t, after, resp); !bytes.Equal(got, plaintext) {
		t.Fatal("a new provider from the same config unwrapped a different data key")
	}
}

func TestConfiguredKeysFromTOMLKeepTheirCase(t *testing.T) {
	v := viper.New()
	v.SetConfigType("toml")
	raw, _ := hex.DecodeString(keyB)
	toml := `
[kms.providers.local]
type = "local"
default_key_id = "alias/Customer-B"

[[kms.providers.local.keys]]
key_id = "Customer-A"
key_material = "` + keyA + `"

[[kms.providers.local.keys]]
key_id = "Customer-B"
key_material = "` + base64.StdEncoding.EncodeToString(raw) + `"
aliases = ["Customer-B"]
`
	if err := v.ReadConfig(strings.NewReader(toml)); err != nil {
		t.Fatal(err)
	}
	providers := v.GetStringMap("kms")["providers"].(map[string]interface{})
	p := newProvider(t, mapConfig(providers["local"].(map[string]interface{})))

	fromSub, err := NewLocalKMSProvider(v.Sub("kms.providers.local"))
	if err != nil {
		t.Fatalf("NewLocalKMSProvider(viper): %v", err)
	}
	fromProxy, err := NewLocalKMSProvider(util.NewViperProxy(v.Sub("kms.providers.local")))
	if err != nil {
		t.Fatalf("NewLocalKMSProvider(proxy): %v", err)
	}

	for name, p := range map[string]kms.KMSProvider{"map": p, "viper": fromSub, "proxy": fromProxy} {
		id, err := p.GetKeyID(context.Background(), "Customer-A")
		if err != nil || id != "Customer-A" {
			t.Fatalf("%s: GetKeyID(Customer-A) = %q, %v", name, id, err)
		}
		if resp := wrap(t, p, ""); resp.KeyID != "Customer-B" {
			t.Fatalf("%s: default key is %q, want Customer-B", name, resp.KeyID)
		}
	}
}

func TestDefaultKeyIDNamesAnAliasAsRequestsDo(t *testing.T) {
	keys := `"keys": [{"key_id": "k1", "key_material": "KEY_A", "aliases": ["customer-a"]}]`
	p := newProvider(t, jsonConfig(t, `{"default_key_id": "alias/customer-a", `+keys+`}`))
	if resp := wrap(t, p, ""); resp.KeyID != "k1" {
		t.Fatalf("default key is %q, want k1", resp.KeyID)
	}
	if _, err := p.GetKeyID(context.Background(), "customer-a"); err == nil {
		t.Fatal("a request resolved a bare alias")
	}
	if _, err := NewLocalKMSProvider(jsonConfig(t, `{"default_key_id": "customer-a", `+keys+`}`)); err == nil {
		t.Fatal("default_key_id resolved a bare alias, which a request doesn't")
	}
}

func TestKeyARNsResolve(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "customer-a", "key_material": "KEY_A", "aliases": ["a"]}]}`))
	desc, err := p.DescribeKey(context.Background(), &kms.DescribeKeyRequest{KeyID: "customer-a"})
	if err != nil {
		t.Fatal(err)
	}

	for _, keyID := range []string{desc.ARN, "arn:aws:kms:local:000000000000:alias/a"} {
		if resp := wrap(t, p, keyID); resp.KeyID != "customer-a" {
			t.Errorf("GenerateDataKey(%q) used key %q, want customer-a", keyID, resp.KeyID)
		}
	}
}

func TestKeysConfiguredAsARNs(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"default_key_id": "arn:aws:kms:local:000000000000:key/a", "keys": [
		{"key_id": "arn:aws:kms:local:000000000000:key/a", "key_material": "KEY_A", "aliases": ["arn:aws:kms:local:000000000000:alias/x"]}]}`))

	for _, keyID := range []string{"", "a", "alias/x"} {
		resp := wrap(t, p, keyID)
		if resp.KeyID != "a" {
			t.Fatalf("GenerateDataKey(%q) used key %q, want a", keyID, resp.KeyID)
		}
		unwrap(t, p, resp)
	}
}

func TestDefaultKeyAnswersS3DefaultAlias(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"default_key_id": "b", "keys": [
		{"key_id": "a", "key_material": "KEY_A"}, {"key_id": "b", "key_material": "KEY_B"}]}`))
	if resp := wrap(t, p, "alias/aws/s3"); resp.KeyID != "b" {
		t.Fatalf("alias/aws/s3 names %q, want the default key b", resp.KeyID)
	}

	claimed := newProvider(t, jsonConfig(t, `{"default_key_id": "b", "keys": [
		{"key_id": "a", "key_material": "KEY_A", "aliases": ["aws/s3"]}, {"key_id": "b", "key_material": "KEY_B"}]}`))
	if resp := wrap(t, claimed, "alias/aws/s3"); resp.KeyID != "a" {
		t.Fatalf("alias/aws/s3 names %q, want a, which lists it", resp.KeyID)
	}

	for _, cfg := range []string{`{}`, `{"enableOnDemandCreate": true}`} {
		generated := newProvider(t, jsonConfig(t, cfg))
		if got, want := wrap(t, generated, "alias/aws/s3").KeyID, wrap(t, generated, "").KeyID; got != want {
			t.Errorf("%s: alias/aws/s3 names %q, want the generated default key %q", cfg, got, want)
		}
	}
}

func TestEmptyKeyARNNamesNoKey(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"default_key_id": "a", "keys": [{"key_id": "a", "key_material": "KEY_A"}]}`))
	_, err := p.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{
		KeyID:   "arn:aws:kms:local:000000000000:key/",
		KeySpec: kms.KeySpecAES256,
	})
	if !hasCode(err, kms.ErrCodeNotFoundException) {
		t.Fatalf("GenerateDataKey of an ARN with no key ID = %v, want NotFoundException", err)
	}
}

func TestOnDemandWithKeysIsRejectedFromTOML(t *testing.T) {
	v := viper.New()
	v.SetConfigType("toml")
	toml := `
[kms.providers.local]
type = "local"
enableOnDemandCreate = true

[[kms.providers.local.keys]]
key_id = "a"
key_material = "` + keyA + `"
`
	if err := v.ReadConfig(strings.NewReader(toml)); err != nil {
		t.Fatal(err)
	}
	cfg := v.GetStringMap("kms")["providers"].(map[string]interface{})["local"].(map[string]interface{})

	manager := kms.GetKMSManager()
	const name = "local-toml-on-demand-test"
	if err := manager.AddKMSProvider(name, &kms.KMSConfig{Provider: "local", Config: cfg}); err == nil {
		manager.RemoveKMSProvider(name)
		t.Fatal("enableOnDemandCreate with keys accepted from TOML")
	}
}

func TestLookupsCreateNoKeys(t *testing.T) {
	lost := wrap(t, newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)), "lost-key")
	p := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	before := len(p.generated.keys)

	ctx := context.Background()
	_, decryptErr := p.Decrypt(ctx, &kms.DecryptRequest{CiphertextBlob: lost.CiphertextBlob, EncryptionContext: testContext})
	_, describeErr := p.DescribeKey(ctx, &kms.DescribeKeyRequest{KeyID: "unknown"})
	_, keyIDErr := p.GetKeyID(ctx, "unknown")
	for name, err := range map[string]error{"Decrypt": decryptErr, "DescribeKey": describeErr, "GetKeyID": keyIDErr} {
		if !hasCode(err, kms.ErrCodeNotFoundException) {
			t.Errorf("%s of an unknown key = %v, want NotFoundException", name, err)
		}
	}
	if n := len(p.generated.keys); n != before {
		t.Errorf("lookups of unknown keys added %d keys", n-before)
	}
}

type plainConfig struct{}

func (plainConfig) GetString(string) string                  { return "" }
func (plainConfig) GetBool(string) bool                      { return false }
func (plainConfig) GetInt(string) int                        { return 0 }
func (plainConfig) GetStringSlice(string) []string           { return nil }
func (plainConfig) SetDefault(key string, value interface{}) {}

func TestConfigWithoutKeyLookupIsRejected(t *testing.T) {
	if _, err := NewLocalKMSProvider(plainConfig{}); err == nil {
		t.Fatal("a configuration the keys can't be read from was accepted")
	}
}

func TestConfiguredKeysThroughKMSManager(t *testing.T) {
	cfg := jsonConfig(t, `{"default_key_id": "customer-a", "keys": [{"key_id": "customer-a", "key_material": "KEY_A"}]}`)
	manager := kms.GetKMSManager()
	const name = "local-configured-keys-test"
	if err := manager.AddKMSProvider(name, &kms.KMSConfig{Provider: "local", Config: cfg}); err != nil {
		t.Fatal(err)
	}
	defer manager.RemoveKMSProvider(name)

	p, err := manager.GetKMSProviderByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if resp := wrap(t, p, ""); resp.KeyID != "customer-a" {
		t.Fatalf("default key is %q, want customer-a", resp.KeyID)
	}
}

func TestHexAndBase64NameTheSameKey(t *testing.T) {
	raw, _ := hex.DecodeString(keyA)
	fromHex := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`))
	fromBase64 := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "`+base64.StdEncoding.EncodeToString(raw)+`"}]}`))

	fromSecretFile := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A\n"}]}`))

	resp := wrap(t, fromHex, "a")
	if got := unwrap(t, fromBase64, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("hex and base64 forms of the same material gave different keys")
	}
	if got := unwrap(t, fromSecretFile, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("hex material ending in a newline gave a different key")
	}
}

func TestConfiguredKeysLeaveNoGeneratedFallback(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`))

	for _, keyID := range []string{"", "unknown"} {
		_, err := p.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{
			KeyID:   keyID,
			KeySpec: kms.KeySpecAES256,
		})
		if !hasCode(err, kms.ErrCodeNotFoundException) {
			t.Errorf("GenerateDataKey(%q) = %v, want NotFoundException", keyID, err)
		}
	}
}

func TestInvalidKeyConfig(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	cases := map[string]string{
		"missing key_id":               `{"keys": [{"key_material": "KEY_A"}]}`,
		"alias as key_id":              `{"keys": [{"key_id": "alias/a", "key_material": "KEY_A"}]}`,
		"missing key_material":         `{"keys": [{"key_id": "a"}]}`,
		"short key_material":           `{"keys": [{"key_id": "a", "key_material": "` + short + `"}]}`,
		"64 characters, not hex":       `{"keys": [{"key_id": "a", "key_material": "` + strings.Repeat("g", 64) + `"}]}`,
		"not base64":                   `{"keys": [{"key_id": "a", "key_material": "not a key"}]}`,
		"duplicate key_id":             `{"keys": [{"key_id": "a", "key_material": "KEY_A"}, {"key_id": "a", "key_material": "KEY_B"}]}`,
		"alias of another key":         `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": ["x"]}, {"key_id": "b", "key_material": "KEY_B", "aliases": ["alias/x"]}]}`,
		"alias listed twice":           `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": ["x", "alias/x"]}]}`,
		"unknown default_key_id":       `{"default_key_id": "b", "keys": [{"key_id": "a", "key_material": "KEY_A"}]}`,
		"keys not a list":              `{"keys": {"a": "KEY_A"}}`,
		"aliases not strings":          `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": [1]}]}`,
		"empty alias":                  `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": [""]}]}`,
		"blank alias":                  `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": [" "]}]}`,
		"alias with spaces":            `{"keys": [{"key_id": "a", "key_material": "KEY_A", "aliases": ["x "]}]}`,
		"blank key_id":                 `{"keys": [{"key_id": "  ", "key_material": "KEY_A"}]}`,
		"key_id with spaces":           `{"keys": [{"key_id": " a", "key_material": "KEY_A"}]}`,
		"key_id not a string":          `{"keys": [{"key_id": 1, "key_material": "KEY_A"}]}`,
		"material not a string":        `{"keys": [{"key_id": "a", "key_material": 1}]}`,
		"on-demand with keys":          `{"enableOnDemandCreate": true, "keys": [{"key_id": "a", "key_material": "KEY_A"}]}`,
		"empty keys":                   `{"keys": []}`,
		"default_key_id, no keys":      `{"enableOnDemandCreate": true, "default_key_id": "my-key"}`,
		"default_key_id, empty keys":   `{"default_key_id": "my-key", "keys": []}`,
		"material as key_id":           `{"keys": [{"key_id": "KEY_A"}]}`,
		"material as key_id, newline":  `{"keys": [{"key_id": "KEY_A\n", "key_material": "KEY_B"}]}`,
		"key_id an empty ARN":          `{"keys": [{"key_id": "arn:aws:kms:local:000000000000:key/", "key_material": "KEY_A"}]}`,
		"default_key_id an empty ARN":  `{"default_key_id": "arn:aws:kms:local:000000000000:key/", "keys": [{"key_id": "a", "key_material": "KEY_A"}]}`,
		"default_key_id not a string":  `{"default_key_id": 1, "keys": [{"key_id": "a", "key_material": "KEY_A"}]}`,
		"material as key_id, twice":    `{"keys": [{"key_id": "KEY_A", "key_material": "KEY_B"}, {"key_id": "KEY_A", "key_material": "KEY_B"}]}`,
		"material as alias, twice":     `{"keys": [{"key_id": "a", "key_material": "KEY_B", "aliases": ["KEY_A", "KEY_A"]}]}`,
		"material as alias key_id":     `{"keys": [{"key_id": "alias/KEY_A", "key_material": "KEY_B"}]}`,
		"material as default_key_id":   `{"default_key_id": "KEY_A", "keys": [{"key_id": "a", "key_material": "KEY_B"}]}`,
		"material as default, no keys": `{"default_key_id": "KEY_A"}`,
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewLocalKMSProvider(jsonConfig(t, cfg))
			if err == nil {
				t.Fatal("config accepted")
			}
			if strings.Contains(err.Error(), keyA) || strings.Contains(err.Error(), keyB) {
				t.Fatalf("error carries key material: %v", err)
			}
		})
	}
}

func TestFailedLoadClearsLoadedKeys(t *testing.T) {
	p := &LocalKMSProvider{keys: make(map[string]*LocalKey), generated: newGeneratedKeys(), created: make(map[string]bool)}
	if err := p.loadConfig(jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}, {"key_id": "b", "key_material": "typo"}]}`)); err == nil {
		t.Fatal("config accepted")
	}
	if !p.closed || len(p.keys) != 0 {
		t.Fatalf("a failed load left %d keys in the provider", len(p.keys))
	}
}

func TestRefusedKeyIsCleared(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	material, _ := hex.DecodeString(keyB)
	if err := p.registerKey(newLocalKey("a", "", material, kms.KeyOriginExternal, nil)); err == nil {
		t.Fatal("a second key a was registered")
	}
	if !bytes.Equal(material, make([]byte, 32)) {
		t.Fatal("the refused key's material wasn't cleared")
	}
}

func TestKeyInUseKeepsMaterialAfterClose(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	key, err := p.getKey("a")
	if err != nil {
		t.Fatal(err)
	}
	created, err := p.CreateKey("test", nil)
	if err != nil {
		t.Fatal(err)
	}
	createdWithID, err := p.CreateKeyWithID("b", "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Close()

	if want, _ := hex.DecodeString(keyA); !bytes.Equal(key.KeyMaterial, want) {
		t.Fatal("Close zeroed the material of a key a request still holds")
	}
	for name, k := range map[string]*LocalKey{"CreateKey": created, "CreateKeyWithID": createdWithID} {
		if bytes.Equal(k.KeyMaterial, make([]byte, 32)) {
			t.Errorf("Close zeroed the material of the key %s returned", name)
		}
	}
}

func TestClosedProviderCreatesNoKeys(t *testing.T) {
	configured := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	onDemand := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	configured.Close()
	onDemand.Close()

	for p, keyID := range map[kms.KMSProvider]string{configured: "a", onDemand: "on-demand"} {
		_, err := p.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{KeyID: keyID, KeySpec: kms.KeySpecAES256})
		if !hasCode(err, kms.ErrCodeKeyUnavailable) {
			t.Errorf("GenerateDataKey(%q) after Close = %v, want KeyUnavailableException", keyID, err)
		}
	}
	if _, err := onDemand.CreateKey("test", nil); !errors.Is(err, errProviderClosed) {
		t.Errorf("CreateKey after Close = %v, want the provider closed error", err)
	}
	if _, err := onDemand.CreateKeyWithID("on-demand", "test"); !errors.Is(err, errProviderClosed) {
		t.Errorf("CreateKeyWithID after Close = %v, want the provider closed error", err)
	}
	if n := len(onDemand.keys) + len(onDemand.generated.keys); n != 0 {
		t.Errorf("closed provider holds %d keys", n)
	}
}

func TestOnDemandKeyIsNotReplaced(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	resp := wrap(t, p, "bucket-key")

	if _, err := p.createOnDemandKey("bucket-key"); err != nil {
		t.Fatal(err)
	}
	if got := unwrap(t, p, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a second create replaced the key a data key was wrapped under")
	}
}

func TestCreateKeyKeepsConfiguredAliases(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "customer-a", "key_material": "KEY_A", "aliases": ["a"]}]}`)).(*LocalKMSProvider)
	if _, err := p.CreateKey("test", []string{"a"}); err == nil {
		t.Fatal("CreateKey took an alias of a configured key")
	}
	if resp := wrap(t, p, "alias/a"); resp.KeyID != "customer-a" {
		t.Fatalf("alias/a names %q, want customer-a", resp.KeyID)
	}
}

func TestDataKeysWrappedDuringCloseStayReadable(t *testing.T) {
	cfg := `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`
	closing := newProvider(t, jsonConfig(t, cfg))

	const wrapsBeforeClose = 64
	ready := make(chan struct{})
	var mu sync.Mutex
	var wrapped []*kms.GenerateDataKeyResponse
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				resp, err := closing.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{
					KeyID:             "a",
					KeySpec:           kms.KeySpecAES256,
					EncryptionContext: testContext,
				})
				if err != nil {
					return
				}
				mu.Lock()
				wrapped = append(wrapped, resp)
				if len(wrapped) == wrapsBeforeClose {
					close(ready)
				}
				mu.Unlock()
			}
		}()
	}
	<-ready
	closing.Close()
	wg.Wait()

	reloaded := newProvider(t, jsonConfig(t, cfg))
	for _, resp := range wrapped {
		if got := unwrap(t, reloaded, resp); !bytes.Equal(got, resp.Plaintext) {
			t.Fatal("a data key wrapped while the provider closed doesn't unwrap after a reload")
		}
	}
}

// TestGeneratedKeysSurviveAReload checks that the keys generated in memory carry over to the
// instance every reload builds, which the chart's reloader also sends when it starts, whether
// the configuration is unchanged, changes a cache setting or adds a keys list.
func TestGeneratedKeysSurviveAReload(t *testing.T) {
	for _, fields := range []string{`"type": "local"`, `"type": "local", "enableOnDemandCreate": true`} {
		t.Run(fields, func(t *testing.T) {
			defer kms.LoadKMSFromConfig(nil)
			load := func(fields string) kms.KMSProvider {
				t.Helper()
				cfg := jsonConfig(t, `{"providers": {"local-reload-test": {`+fields+`}}}`)
				if err := kms.LoadKMSFromConfig(map[string]interface{}(cfg)); err != nil {
					t.Fatal(err)
				}
				return kms.GetGlobalKMS()
			}

			first := load(fields)
			wrapped := []*kms.GenerateDataKeyResponse{wrap(t, first, ""), wrap(t, first, "alias/aws/s3")}
			if strings.Contains(fields, "enableOnDemandCreate") {
				wrapped = append(wrapped, wrap(t, first, "bucket-key"), wrap(t, first, "alias/bucket-alias"))
			}

			previous := first
			for _, reload := range []string{
				fields,
				fields + `, "cache_ttl": "30m"`,
				`"type": "local", "keys": [{"key_id": "a", "key_material": "KEY_A"}], "default_key_id": "a"`,
			} {
				reloaded := load(reload)
				if reloaded == previous {
					t.Fatalf("a reload to {%s} kept the previous instance", reload)
				}
				// The manager closes it after a grace period, which the keys have to outlive.
				previous.Close()
				previous = reloaded
				for _, resp := range wrapped {
					if got := unwrap(t, reloaded, resp); !bytes.Equal(got, resp.Plaintext) {
						t.Fatalf("a data key wrapped under %s doesn't unwrap after a reload to {%s}", resp.KeyID, reload)
					}
				}
				want := wrapped[0].KeyID
				if strings.Contains(reload, "default_key_id") {
					want = "a"
				}
				if got := wrap(t, reloaded, "").KeyID; got != want {
					t.Fatalf("after a reload to {%s} a request naming no key gets %s, want %s", reload, got, want)
				}
			}
		})
	}
}

func TestReloadConfiguringAGeneratedKeysNameFailsThatProvider(t *testing.T) {
	defer kms.LoadKMSFromConfig(nil)
	load := func(global, other string) error {
		cfg := jsonConfig(t, `{"default_provider": "collide-global", "providers": {
			"collide-global": {"type": "local", `+global+`},
			"collide-other": {"type": "local", `+other+`}}}`)
		return kms.LoadKMSFromConfig(map[string]interface{}(cfg))
	}
	byName := func(name string) kms.KMSProvider {
		p, err := kms.GetKMSManager().GetKMSProviderByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const onDemand = `"enableOnDemandCreate": true`
	if err := load(onDemand, onDemand); err != nil {
		t.Fatal(err)
	}
	global, other := byName("collide-global"), byName("collide-other")
	onGlobal, onOther := wrap(t, global, "key-a"), wrap(t, other, "key-a")

	const configured = `"keys": [{"key_id": "key-a", "key_material": "KEY_A"}]`
	if err := load(onDemand, configured); err != nil {
		t.Fatalf("a provider S3 doesn't use failed the reload: %v", err)
	}
	if byName("collide-other") != other {
		t.Fatal("the provider configuring a generated key's name didn't keep its previous instance")
	}
	global = byName("collide-global")
	if err := load(configured, onDemand); err == nil || !strings.Contains(err.Error(), "key-a") {
		t.Fatalf("configuring a generated key's name on the global provider = %v, want an error naming key-a", err)
	}
	if kms.GetGlobalKMS() != global {
		t.Fatal("a failed reload changed the global provider")
	}
	for p, resp := range map[kms.KMSProvider]*kms.GenerateDataKeyResponse{global: onGlobal, other: onOther} {
		if got := unwrap(t, p, resp); !bytes.Equal(got, resp.Plaintext) {
			t.Fatal("a generated key doesn't unwrap after a failed reload")
		}
	}
}

func TestKeysGeneratedAfterAHandoverStayReadable(t *testing.T) {
	old := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	if err := p.InheritKeys(old); err != nil {
		t.Fatal(err)
	}

	resp := wrap(t, old, "created-after-handover")
	old.Close()
	if got := unwrap(t, p, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a key the replaced instance generated after the handover doesn't unwrap")
	}

	p.Close()
	if n := len(p.generated.keys); n != 0 {
		t.Fatalf("the last instance closing left %d generated keys", n)
	}
}

func TestConfiguredKeysOnlyUnwrapWithInheritedKeys(t *testing.T) {
	old := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	wrapped := []*kms.GenerateDataKeyResponse{wrap(t, old, ""), wrap(t, old, "bucket-key")}
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	if err := p.InheritKeys(old); err != nil {
		t.Fatal(err)
	}
	old.Close()

	for _, resp := range wrapped {
		if got := unwrap(t, p, resp); !bytes.Equal(got, resp.Plaintext) {
			t.Fatalf("a data key wrapped under %s doesn't unwrap", resp.KeyID)
		}
	}
	for _, keyID := range []string{wrapped[0].KeyID, "alias/seaweedfs-default", "bucket-key"} {
		if _, err := p.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{KeyID: keyID, KeySpec: kms.KeySpecAES256}); !hasCode(err, kms.ErrCodeNotFoundException) {
			t.Errorf("GenerateDataKey(%q) = %v, want NotFoundException", keyID, err)
		}
		if _, err := p.DescribeKey(context.Background(), &kms.DescribeKeyRequest{KeyID: keyID}); !hasCode(err, kms.ErrCodeNotFoundException) {
			t.Errorf("DescribeKey(%q) = %v, want NotFoundException", keyID, err)
		}
	}

	created, err := p.CreateKey("test", []string{"made"})
	if err != nil {
		t.Fatal(err)
	}
	for _, keyID := range []string{created.KeyID, "alias/made"} {
		if resp := wrap(t, p, keyID); resp.KeyID != created.KeyID {
			t.Errorf("%s wraps under %s, want the key the instance created", keyID, resp.KeyID)
		}
	}
}

func TestDroppingConfiguredKeysKeepsTheGeneratedDefault(t *testing.T) {
	old := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "a", "key_material": "KEY_A"}], "default_key_id": "a"}`)).(*LocalKMSProvider)
	p := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	want := p.generated.defaultKeyID
	if err := p.InheritKeys(old); err != nil {
		t.Fatal(err)
	}
	old.Close()

	resp := wrap(t, p, "")
	if resp.KeyID != want {
		t.Fatalf("a request naming no key gets %s, want the generated default %s", resp.KeyID, want)
	}
	if got := unwrap(t, p, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a data key wrapped under the generated default doesn't unwrap")
	}
}

func TestAnAliasNamesAConfiguredAndAGeneratedKeyAcrossReloads(t *testing.T) {
	const configured = `{"keys": [{"key_id": "k", "key_material": "KEY_A", "aliases": ["seaweedfs-default"]}], "default_key_id": "k"}`
	first := newProvider(t, jsonConfig(t, configured)).(*LocalKMSProvider)
	p := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	generated := p.generated.defaultKeyID
	if err := p.InheritKeys(first); err != nil {
		t.Fatal(err)
	}
	first.Close()

	resp := wrap(t, p, "alias/seaweedfs-default")
	if resp.KeyID != generated {
		t.Fatalf("alias/seaweedfs-default names %s once the keys are dropped, want the generated default %s", resp.KeyID, generated)
	}

	again := newProvider(t, jsonConfig(t, configured)).(*LocalKMSProvider)
	if err := again.InheritKeys(p); err != nil {
		t.Fatalf("configuring the alias the generated default has = %v", err)
	}
	if got := wrap(t, again, "alias/seaweedfs-default").KeyID; got != "k" {
		t.Fatalf("alias/seaweedfs-default names %s on the instance configuring it, want k", got)
	}
	if got := wrap(t, p, "alias/seaweedfs-default").KeyID; got != generated {
		t.Fatalf("alias/seaweedfs-default names %s on the replaced instance, want the generated default %s", got, generated)
	}
	p.Close()
	if got := unwrap(t, again, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a data key wrapped under the generated default doesn't unwrap")
	}
}

func TestConfiguringAGeneratedKeysNameFailsTheHandover(t *testing.T) {
	old := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	resp := wrap(t, old, "key-a")

	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "key-a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	err := p.InheritKeys(old)
	if err == nil || !strings.Contains(err.Error(), "key-a") {
		t.Fatalf("InheritKeys = %v, want an error naming key-a", err)
	}
	if p.generated == old.generated {
		t.Fatal("a failed handover shared the generated keys")
	}
	if got := unwrap(t, old, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a failed handover lost a key the replaced instance generated")
	}
	if err := p.InheritKeys(newProvider(t, jsonConfig(t, `{}`))); err != nil {
		t.Fatalf("a handover after a failed one = %v", err)
	}
}

func TestReplacedInstanceGeneratesNoKeyUnderAConfiguredName(t *testing.T) {
	old := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`)).(*LocalKMSProvider)
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "key-a", "key_material": "KEY_A"}]}`)).(*LocalKMSProvider)
	if err := p.InheritKeys(old); err != nil {
		t.Fatal(err)
	}

	if _, err := old.GenerateDataKey(context.Background(), &kms.GenerateDataKeyRequest{KeyID: "key-a", KeySpec: kms.KeySpecAES256}); !hasCode(err, kms.ErrCodeKeyUnavailable) {
		t.Fatalf("GenerateDataKey(key-a) on the replaced instance = %v, want KeyUnavailableException", err)
	}
	if resp := wrap(t, p, "key-a"); resp.KeyID != "key-a" {
		t.Fatalf("key-a names %q", resp.KeyID)
	}

	p.Close()
	resp := wrap(t, old, "key-a")
	if got := unwrap(t, old, resp); !bytes.Equal(got, resp.Plaintext) {
		t.Fatal("a key generated once the configuring instance closed doesn't unwrap")
	}
}

func TestSecondHandoverIsRefused(t *testing.T) {
	first := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	second := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	p := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	if err := p.InheritKeys(first); err != nil {
		t.Fatal(err)
	}
	if err := p.InheritKeys(second); err == nil {
		t.Fatal("an instance shared the keys of a second instance")
	}
	if p.generated != first.generated {
		t.Fatal("a refused handover dropped the keys shared by the first one")
	}
}

func TestCreateKeyWithIDRefusesTakenIDs(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"keys": [{"key_id": "configured", "key_material": "KEY_A", "aliases": ["a"]}]}`)).(*LocalKMSProvider)
	if _, err := p.CreateKeyWithID("generated", "test"); err != nil {
		t.Fatal(err)
	}
	for _, keyID := range []string{"configured", "generated"} {
		if _, err := p.CreateKeyWithID(keyID, "test"); err == nil {
			t.Errorf("CreateKeyWithID took the key ID %q, which a key already has", keyID)
		}
	}
	if key, err := p.getKey("configured"); err != nil || key.Origin != kms.KeyOriginExternal {
		t.Fatalf("CreateKeyWithID replaced a configured key: %v", err)
	}
}

func TestCreateKeyWithIDRefusesBlankIDsAndAliases(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	for _, keyID := range []string{"", " ", "alias/x", "arn:aws:kms:local:000000000000:alias/x"} {
		if _, err := p.CreateKeyWithID(keyID, "test"); err == nil {
			t.Errorf("CreateKeyWithID took the key ID %q", keyID)
		}
	}
}

func TestOnDemandAliasGetsAGeneratedKeyID(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{"enableOnDemandCreate": true}`))
	for _, alias := range []string{"alias/bucket", "arn:aws:kms:local:000000000000:alias/bucket-arn"} {
		resp := wrap(t, p, alias)
		if strings.HasPrefix(resp.KeyID, "alias/") {
			t.Fatalf("%s created a key whose ID is the alias %s", alias, resp.KeyID)
		}
		if got := wrap(t, p, keyName(alias)).KeyID; got != resp.KeyID {
			t.Fatalf("%s names %s, want the key it created, %s", keyName(alias), got, resp.KeyID)
		}
	}
}

func TestCreateKeyAliases(t *testing.T) {
	p := newProvider(t, jsonConfig(t, `{}`)).(*LocalKMSProvider)
	created, err := p.CreateKey("test", []string{"arn:aws:kms:local:000000000000:alias/x"})
	if err != nil {
		t.Fatal(err)
	}
	if resp := wrap(t, p, "alias/x"); resp.KeyID != created.KeyID {
		t.Fatalf("alias/x names %s, want %s", resp.KeyID, created.KeyID)
	}
	for _, alias := range []string{"", " ", "alias/"} {
		if _, err := p.CreateKey("test", []string{alias}); err == nil {
			t.Errorf("CreateKey took the alias %q", alias)
		}
	}
}
