package redact

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeNFKCPercentBase64ZeroWidth(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"fullwidth", "\uff53\uff4b\uff0d\uff21\uff22\uff23\uff11\uff12\uff13", "sk-ABC123"},
		{"ligature", "of\ufb01ce", "office"},
		{"math bold", "\U0001d42c\U0001d41e\U0001d41c\U0001d42b\U0001d41e\U0001d42d", "secret"},
		{"combining", "cafe\u0301", "caf\u00e9"},
		{"zero width", "s\u200bk-\u200cA\u200dB\u2060C\ufeffD\u00adE", "sk-ABCDE"},
		{"whitespace", "  alpha\n\t beta\r\n gamma  ", "alpha beta gamma"},
		{"percent", "s%6B%2D%41%42%43", "sk-ABC"},
		{"double percent", "s%256B%2dABC", "sk-ABC"},
		{"bad percent", "100% sure %zz", "100% sure %zz"},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("%s: Normalize(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
	if got := Normalize("e\u0301"); got != "\u00e9" {
		t.Fatalf("canonical composition failed: got %q", got)
	}
}

func TestDetectorCoveragePerFormat(t *testing.T) {
	r := Default()
	bad := []struct {
		name string
		text string
	}{
		{"private key header", "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC\n-----END RSA PRIVATE KEY-----"},
		{"private key split lines", "-----BEGIN\nEC\nPRIVATE KEY-----\nSYNTHETIC"},
		{"private key mixed case", "-----bEgIn OpenSSH pRiVaTe KeY-----"},
		{"private key url encoded", "-----BEGIN%20RSA%20PRIVATE%20KEY-----"},
		{"api sk", "sk-SYNTHETIC0000000000000000"},
		{"api sk mixed case", "SK-ANT-API03-SYNTHETIC0000000000000000"},
		{"api github", "ghp_SYNTHETIC0000000000000000000000"},
		{"api aws", "AKIA0000000000000000"},
		{"api slack", "xoxb" + "-000000000000-SYNTHETICINVALID"},
		{"api stripe", "sk_l" + "ive_SYNTHETIC0000000000000000"},
		{"api google", "AIzaSynthetic0000000000000000000000000"},
		{"api assignment", "api_key = SYNTHETIC000000000000"},
		{"api bearer", "Authorization: Bearer SYNTHETICTOKEN0000000000000000000000"},
		{"api nfkc fullwidth", "\uff53\uff4b\uff0dSYNTHETIC0000000000000000"},
		{"api zero width", "s\u200bk-\u200cSYNTH\u200dETIC0000000000000000"},
		{"api percent", "sk%2DSYNTHETIC0000000000000000"},
		{"api base64 wrapped", "c2stU1lOVEhFVElDMDAwMDAwMDAwMDAwMDAwMDAwMDAw"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.INVALID_SIGNATURE_0000"},
		{"jwt mixed case", "EYJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.INVALID_SIGNATURE_0000"},
		{"jwt base64 wrapped", "ZXlKaGJHY2lPaUpJVXpJMU5pSjkuZXlKemRXSWlPaUp6ZVc1MGFHVnBZeUo5LklOVkFMSURfU0lHTkFUVVJFXzAwMDA"},
		{"credential url", "https://synthetic-user:synthetic-pass@example.invalid/path"},
		{"credential url mixed case", "HTTPS://Synthetic-User:Synthetic-Pass@example.invalid/x"},
		{"credential url percent", "postgres%3A%2F%2Fsynthetic_user%3Asynthetic_pass%40db.invalid%2Fapp"},
		{"credential url split", "https://synthetic-user:synthetic-\npass@example.invalid/x"},
		{"credential url zero width", "https://synthetic\u200b-user:synthetic\u200b-pass@example.invalid/"},
		{"credential url base64", "aHR0cHM6Ly9zeW50aGV0aWMtdXNlcjpzeW50aGV0aWMtcGFzc0BleGFtcGxlLmludmFsaWQvcGF0aA=="},
		{"high entropy", "Zx9Qv2Lm7Tp4Rk8Ws3Nc6Hb1Jf0Yd5Ug"},
		{"high entropy fullwidth", "\uff3a\uff58\uff19\uff31\uff56\uff12\uff2c\uff4d\uff17\uff34\uff30\uff14\uff32\uff4b\uff18\uff37\uff53\uff13\uff2e\uff43\uff16\uff28\uff42\uff11\uff2a\uff46\uff10\uff39\uff44\uff15\uff35\uff47"},
		{"high entropy zero width", "Zx9Qv\u200b2Lm7T\u200cp4Rk8Ws3Nc6Hb1Jf0Yd5Ug"},
		{"long base64", "U1lOVEhFVElDLUlOVkFMSUQtQkFTRTY0LUJMT0ItTk9ULUEtUkVBTC1TRUNSRVQ="},
		{"long hex", "deadbeef00000000000000000000000000000000000000000000000000000000"},
		{"long hex mixed case", "DeAdBeEf00000000000000000000000000000000000000000000000000000000"},
		{"email", "Contact synthetic.person@example.invalid for details."},
		{"email mixed case", "Contact Synthetic.Person@Example.Invalid for details."},
		{"email percent", "Contact synthetic.person%40example.invalid for details."},
		{"email zero width", "Contact synthetic.person@exa\u200bmple.invalid for details."},
	}
	for _, tc := range bad {
		res := r.Scan(tc.text)
		if !res.Rejected {
			t.Errorf("%s: not rejected: %q", tc.name, tc.text)
		}
		if res.Detector == "" {
			t.Errorf("%s: rejected without detector name", tc.name)
		}
	}

	good := []string{
		"Refactoring the parser module; tests 14 of 20 pass.",
		"Waiting on CI for PR #482; the retry passed.",
		"Investigating a slow snapshot refresh in internal/endpoint/state.go.",
		"Reviewing the adapter protocol changes with Alice and Bob.",
		"Contact alice@example.com about the release.",
	}
	allow := mustRedactor(t, Config{EmailAllowlist: []string{"example.com"}})
	for _, text := range good {
		if res := allow.Scan(text); res.Rejected {
			t.Errorf("good text rejected by %q: %q", res.Detector, text)
		}
	}
	if res := Default().Scan("Contact alice@example.com about the release."); !res.Rejected || res.Detector != "email" {
		t.Errorf("default empty allowlist must reject email: %+v", res)
	}
	if res := allow.Scan("Contact alice@mail.example.com."); res.Rejected {
		t.Errorf("subdomain of allowed domain rejected: %+v", res)
	}
	if res := allow.Scan("Contact alice@evil.invalid."); !res.Rejected || res.Detector != "email" {
		t.Errorf("disallowed domain not rejected: %+v", res)
	}
}

func mustRedactor(t *testing.T, cfg Config) *Redactor {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfigurableOperatorPatternsAndEntropyThreshold(t *testing.T) {
	r := mustRedactor(t, Config{OperatorPatterns: []string{`(?i)project-[0-9]{4}`}})
	if res := r.Scan("Working on project-1234 today."); !res.Rejected || res.Detector != "operator_pattern" {
		t.Errorf("operator pattern did not reject: %+v", res)
	}
	if res := r.Scan("Working on the parser today."); res.Rejected {
		t.Errorf("operator pattern false positive: %+v", res)
	}
	if _, err := New(Config{OperatorPatterns: []string{"("}}); err == nil {
		t.Error("invalid operator pattern should fail")
	}

	text := "Zx9Qv2Lm7Tp4Rk8Ws3Nc6Hb1Jf0Yd5Ug"
	low := mustRedactor(t, Config{HighEntropyThreshold: 3.0, HighEntropyMinLength: 16})
	if !low.Reject(text) {
		t.Error("low entropy threshold should reject")
	}
	high := mustRedactor(t, Config{HighEntropyThreshold: 5.9, HighEntropyMinLength: 16})
	if high.Reject(text) {
		t.Error("high entropy threshold should accept")
	}
}

func TestBase64DecodedDetectionDoesNotMask(t *testing.T) {
	r := Default()
	// Base64 of "token sk-SYNTHETIC0000000000000000 here".
	wrapped := "dG9rZW4gc2stU1lOVEhFVElDMDAwMDAwMDAwMDAwMDAwMDAwIGhlcmU="
	res := r.Scan(wrapped)
	if !res.Rejected {
		t.Fatal("base64-wrapped secret was accepted")
	}
	// A short secret base64-wrapped that does not meet the long-blob threshold
	// must still be detected by decoding candidate runs.
	short := "c2stQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" // sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ
	if !r.Reject(short) {
		t.Fatal("base64-wrapped short secret was accepted")
	}
}

func isolatedDetectorConfig() Config {
	return Config{
		HighEntropyThreshold: 100,
		LongBase64MinLength:  1 << 20,
		LongHexMinLength:     1 << 20,
	}
}

func TestSplitLineDetectionPreservesTokenBoundaries(t *testing.T) {
	plain := mustRedactor(t, isolatedDetectorConfig())
	entropy := mustRedactor(t, Config{
		LongBase64MinLength: 1 << 20,
		LongHexMinLength:    1 << 20,
	})
	base64Only := mustRedactor(t, Config{
		HighEntropyThreshold: 100,
		LongHexMinLength:     1 << 20,
	})
	hexOnly := mustRedactor(t, Config{
		HighEntropyThreshold: 100,
		LongBase64MinLength:  1 << 20,
	})
	cases := []struct {
		name     string
		r        *Redactor
		text     string
		detector string
	}{
		{"email split line", plain, "a@\nexample.invalid", "email"},
		{"aws key split line", plain, "used AKIA00000000\n00000000 today", "api_key"},
		{"bearer split line", plain, "Bearer SYNTHETIC000\n000000000000", "api_key"},
		{"bearer lowercase split line", plain, "Bearer\naaaaaaaaaaaa\naaaaaaaaaaaa", "api_key"},
		{"bearer lowercase split space", plain, "Bearer aaaaaaaaaaaa aaaaaaaaaaaa", "api_key"},
		{"bearer prefixed token", plain, "somePrefix:Bearer" + strings.Repeat("a", 24), "api_key"},
		{"bearer single letter split line", plain, "Bearer\n" + strings.Repeat("a\n", 24), "api_key"},
		{"email split space", plain, "a@ example.invalid", "email"},
		{"aws key split space", plain, "used AKIA00000000 00000000 today", "api_key"},
		{"bearer split space", plain, "Bearer SYNTHETIC000 000000000000", "api_key"},
		{"api key split line", plain, "sk-SYNTHETIC0000\n00000000000000000000000000000000", "api_key"},
		{"jwt split line", plain, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.\nSYNTHETIC_INVALID_SIGNATURE_000000", "jwt"},
		{"credential url split line", plain, "https://synthetic-user:synthetic-\npass@localhost/x", "credential_url"},
		{"credential url encoded slash split line", plain, "https://synthetic-user:synthetic%2F\npass@localhost/path", "credential_url"},
		{"private key split line", plain, "-----BEGIN\nEC\nPRIVATE KEY-----\nSYNTHETIC", "private_key"},
		{"high entropy split line", entropy, "Zx9Qv2Lm7Tp\n4Rk8Ws3Nc6Hb1Jf0Yd5Ug", "high_entropy"},
		{"high entropy split space", entropy, "Zx9Qv2Lm7Tp 4Rk8Ws3Nc6Hb1Jf0Yd5Ug", "high_entropy"},
		{"long base64 split line", base64Only, "U3ludGhldGljQmFzZTY0\nU3BsaXRMaW5lVmFsdWUwMTIzNA==", "long_base64"},
		{"long base64 split space", base64Only, "U3ludGhldGljQmFzZTY0 U3BsaXRMaW5lVmFsdWUwMTIzNA==", "long_base64"},
		{"long hex split line", hexOnly, "deadbeef\n00000000\n00000000\n00000000\n00000000\n00000000\n00000000\n00000000", "long_hex"},
	}
	for _, tc := range cases {
		res := tc.r.Scan(tc.text)
		if !res.Rejected || res.Detector != tc.detector {
			t.Errorf("%s: got %+v, want rejected by %s", tc.name, res, tc.detector)
		}
	}
}

func TestPercentRepresentationsBothScanned(t *testing.T) {
	r := mustRedactor(t, isolatedDetectorConfig())
	cases := []string{
		"https://synthetic-user:synthetic%2Fpass@localhost/path",
		"https://synthetic%3Auser%3Asynthetic%2Fpass%40localhost/path",
		"https://synthetic-user:synthetic%40pass@localhost/path",
		"https://synthetic-user:synthetic%3Apass@localhost/path",
	}
	for _, text := range cases {
		res := r.Scan(text)
		if !res.Rejected || res.Detector != "credential_url" {
			t.Errorf("percent-encoded credential URL %q: got %+v, want credential_url", text, res)
		}
	}
	// The decoded form is still scanned when the original is not credential
	// shaped.
	if res := r.Scan("https%3A%2F%2Fsynthetic-user%3Asynthetic-pass%40localhost%2Fpath"); !res.Rejected || res.Detector != "credential_url" {
		t.Errorf("fully encoded credential URL: got %+v, want credential_url", res)
	}
}

func TestLongBase64AndJWTShapeRegressions(t *testing.T) {
	base64Only := mustRedactor(t, Config{
		HighEntropyThreshold: 100,
		LongHexMinLength:     1 << 20,
	})
	for _, text := range []string{
		strings.Repeat("QUJD", 12),
		strings.Repeat("ZgAa", 12),
		strings.Repeat("ZgAa", 12) + "Zg",
		"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIz",
		"U3ludGhldGljQmFzZTY0U3BsaXRMaW5lVmFsdWUwMTIzNA==",
	} {
		res := base64Only.Scan(text)
		if !res.Rejected || res.Detector != "long_base64" {
			t.Errorf("long base64 %q: got %+v, want long_base64", text, res)
		}
	}
	if res := Default().Scan("eyJhbGciOiJIUzI1NiJ9.e30.AAAA"); !res.Rejected || res.Detector != "jwt" {
		t.Errorf("JWT with empty JSON payload: got %+v, want jwt", res)
	}
}

func TestIsolatedBase64DecodingDetection(t *testing.T) {
	plain := mustRedactor(t, isolatedDetectorConfig())
	readFixture := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "redaction", "bad", name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		return string(data)
	}
	cases := []struct {
		name     string
		file     string
		r        *Redactor
		detector string
	}{
		{"email", "email_base64_wrapped.txt", plain, "email"},
		{"api key", "api_key_base64_wrapped.txt", plain, "api_key"},
		{"credential url", "credential_url_base64_wrapped.txt", plain, "credential_url"},
		{"newline-escaped credential url", "credential_url_base64_newline_escaped.txt", plain, "credential_url"},
		{"newline-escaped email", "email_base64_newline_escaped.txt", plain, "email"},
		{"jwt", "jwt_base64_wrapped.txt", plain, "jwt"},
		{"private key", "private_key_base64_wrapped.txt", plain, "private_key"},
		{
			"high entropy",
			"high_entropy_base64_wrapped.txt",
			mustRedactor(t, Config{
				HighEntropyThreshold: 4.8,
				LongBase64MinLength:  1 << 20,
				LongHexMinLength:     1 << 20,
			}),
			"high_entropy",
		},
	}
	for _, tc := range cases {
		res := tc.r.Scan(readFixture(tc.file))
		if !res.Rejected || res.Detector != tc.detector {
			t.Errorf("base64-wrapped %s: got %+v, want rejected by %s", tc.name, res, tc.detector)
		}
	}
	// Decoding is limited to one level: a twice-wrapped payload is not
	// decoded again after the first pass.
	doubleWrapped := "WVVBS1pYaGhiWEJzWlM1cGJuWmhiR2xr"
	if res := plain.Scan(doubleWrapped); res.Rejected {
		t.Errorf("double base64-wrapped payload was decoded twice: %+v", res)
	}
}

func TestIsolatedVendorFormatDetection(t *testing.T) {
	r := mustRedactor(t, isolatedDetectorConfig())
	cases := []struct {
		name string
		text string
	}{
		{"openai", "sk-SYNTHETIC0000000000000000"},
		{"anthropic", "sk-ant-SYNTHETIC0000000000000000"},
		{"stripe", "sk_l" + "ive_SYNTHETIC0000000000000000"},
		{"github", "ghp_SYNTHETIC0000000000000000000000"},
		{"aws", "AKIA0000000000000000"},
		{"slack", "xoxb" + "-000000000000-SYNTHETICINVALID"},
		{"google aiza", "AIzaSynthetic0000000000000000000000000"},
		{"google ya29", "ya29.SYNTHETIC0000000000000000000000000000"},
		{"sendgrid", "SG.SYNTHETIC0000000000.SYNTHETIC0000000000"},
		{"npm", "npm_SYNTHETIC0000000000000000"},
		{"pypi", "pypi-SYNTHETIC0000000000000000"},
		{"gitlab", "glpat-SYNTHETIC0000000000000000"},
		{"digitalocean", "dop_v1_00000000000000000000000000000000"},
		{"twilio legacy", "sk00000000000000000000000000000000"},
		{"legacy key", "key-" + "00000000000000000000000000000000"},
		{"heroku", "heroku_SYNTHETIC0000000000000000"},
		{"huggingface", "hf_SYNTHETIC00000000000000000000"},
		{"xai", "xai-SYNTHETIC0000000000000000"},
		{"webhook", "whsec_SYNTHETIC0000000000000000"},
		{"bearer", "Authorization: Bearer SYNTHETICTOKEN0000000000000000000000"},
		{"assignment", "api_key = SYNTHETIC000000000000"},
	}
	for _, tc := range cases {
		res := r.Scan(tc.text)
		if !res.Rejected || res.Detector != "api_key" {
			t.Errorf("%s: got %+v, want api_key", tc.name, res)
		}
	}
}

func TestKnownBadCorpusRejected(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "redaction", "bad")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading bad corpus: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("bad corpus is empty")
	}
	r := Default()
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", ent.Name(), err)
		}
		if res := r.Scan(string(data)); !res.Rejected {
			t.Errorf("bad corpus entry %s was accepted", ent.Name())
		}
	}
}

func TestKnownGoodCorpusBaseline(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "redaction", "good")
	baselineData, err := os.ReadFile(filepath.Join(dir, "baseline.txt"))
	if err != nil {
		t.Fatalf("reading good baseline: %v", err)
	}
	baseline := map[string]int{}
	for _, line := range strings.Split(string(baselineData), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid baseline line %q", line)
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			t.Fatalf("invalid baseline value %q: %v", v, err)
		}
		baseline[strings.TrimSpace(k)] = n
	}
	wantAccepted := baseline["accepted"]
	if wantAccepted <= 0 {
		t.Fatal("baseline has no positive accepted count")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading good corpus: %v", err)
	}
	r := Default()
	total := 0
	accepted := 0
	for _, ent := range entries {
		if ent.IsDir() || ent.Name() == "baseline.txt" {
			continue
		}
		total++
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", ent.Name(), err)
		}
		if res := r.Scan(string(data)); !res.Rejected {
			accepted++
		} else {
			t.Logf("good entry rejected by %s: %s", res.Detector, ent.Name())
		}
	}
	if total < baseline["total"] && baseline["total"] > 0 {
		t.Fatalf("good corpus has %d entries, baseline recorded %d", total, baseline["total"])
	}
	if accepted < wantAccepted {
		t.Fatalf("good corpus acceptance dropped to %d, baseline is %d", accepted, wantAccepted)
	}
}
