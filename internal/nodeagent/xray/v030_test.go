package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func TestTempConfigPathAndFormatFlags(t *testing.T) {
	cfgPath := filepath.Join("/var/lib/mixgate", "xray.json")
	tmpPath := TempConfigPath(cfgPath)
	if !strings.HasSuffix(tmpPath, ".tmp.json") {
		t.Fatalf("expected temp path to end with .tmp.json, got %q", tmpPath)
	}
	if strings.HasSuffix(tmpPath, ".json.tmp") {
		t.Fatalf("temp path must never end with .json.tmp: %q", tmpPath)
	}

	testArgs := BuildTestArgs(tmpPath)
	expectedTest := []string{"run", "-test", "-format", "json", "-c", tmpPath}
	if strings.Join(testArgs, " ") != strings.Join(expectedTest, " ") {
		t.Fatalf("unexpected test args: got %v want %v", testArgs, expectedTest)
	}

	runArgs := BuildRunArgs(cfgPath)
	expectedRun := []string{"run", "-format", "json", "-c", cfgPath}
	if strings.Join(runArgs, " ") != strings.Join(expectedRun, " ") {
		t.Fatalf("unexpected run args: got %v want %v", runArgs, expectedRun)
	}
}

func TestAutoInboundVLESSRealityFullConfig(t *testing.T) {
	settings := InboundSettings{
		Decryption: "none",
		Flow:       "xtls-rprx-vision",
		Stream: StreamSettings{
			Network:  "raw",
			Security: "reality",
			Reality: RealitySettings{
				Show:        false,
				Dest:        "www.microsoft.com:443",
				Xver:        0,
				ServerNames: []string{"www.microsoft.com"},
				PrivateKey:  "testPrivateKeyBase64UrlEncoded1234567890123",
				PublicKey:   "testPublicKeyBase64UrlEncoded12345678901234",
				ShortIds:    []string{"abcd1234"},
				SpiderX:     "/",
				Fingerprint: "chrome",
			},
		},
		Sniffing: SniffingSettings{
			Enabled:      true,
			DestOverride: []string{"http", "tls", "quic"},
		},
	}
	rawSettings, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  10,
			Tag:        "auto-vless-reality",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 24443,
			Enabled:    true,
			Settings:   rawSettings,
			Clients: []agenthub.SyncClient{
				{
					ClientID:    7,
					EmailOrName: "alice@mixgate",
					Enabled:     true,
					Config:      json.RawMessage(`{"uuid":"11111111-2222-3333-4444-555555555555"}`),
				},
			},
		},
	}

	policy := &agenthub.AntiBanPolicy{
		BlockPrivate:    true,
		BlockBitTorrent: true,
		BlockAbusePorts: true,
	}

	raw, idx, err := BuildFullConfigWithPolicy(inbounds, nil, nil, 10085, policy)
	if err != nil {
		t.Fatalf("BuildFullConfigWithPolicy failed: %v", err)
	}
	if meta, ok := idx["alice@mixgate"]; !ok || meta.ClientID != 7 || meta.InboundID != 10 {
		t.Fatalf("client index mismatch: %+v", idx)
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("invalid generated JSON: %v", err)
	}
	if _, ok := root["stats"]; !ok {
		t.Fatalf("stats block missing")
	}
	apiObj, _ := root["api"].(map[string]any)
	if apiObj["tag"] != "api" {
		t.Fatalf("api block missing tag: %+v", apiObj)
	}
	policyObj, _ := root["policy"].(map[string]any)
	levels, _ := policyObj["levels"].(map[string]any)
	lvl0, _ := levels["0"].(map[string]any)
	if lvl0["statsUserUplink"] != true || lvl0["statsUserDownlink"] != true || lvl0["statsUserOnline"] != true {
		t.Fatalf("policy.levels.0 missing stats flags: %+v", lvl0)
	}
	sysPol, _ := policyObj["system"].(map[string]any)
	if sysPol["statsInboundUplink"] != true || sysPol["statsInboundDownlink"] != true {
		t.Fatalf("policy.system missing stats flags: %+v", sysPol)
	}

	inbList, _ := root["inbounds"].([]any)
	if len(inbList) < 2 {
		t.Fatalf("expected api + vless inbound, got %d", len(inbList))
	}
	vlessInb, _ := inbList[1].(map[string]any)
	vlessSettings, _ := vlessInb["settings"].(map[string]any)
	if vlessSettings["decryption"] != "none" {
		t.Fatalf("vless decryption must be none, got %v", vlessSettings["decryption"])
	}
	streamSettings, _ := vlessInb["streamSettings"].(map[string]any)
	if streamSettings["security"] != "reality" {
		t.Fatalf("expected reality security, got %v", streamSettings["security"])
	}
	realityObj, _ := streamSettings["realitySettings"].(map[string]any)
	if realityObj["dest"] != "www.microsoft.com:443" {
		t.Fatalf("unexpected reality dest: %+v", realityObj)
	}
}

func TestStatsQueryResetAndOnlineIPs(t *testing.T) {
	args := BuildStatsQueryArgs(10085, true)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-reset") || !strings.Contains(joined, "--server=127.0.0.1:10085") {
		t.Fatalf("stats query must include -reset and server flag: %v", args)
	}

	sample := []byte(`{
		"stat": [
			{"name": "user>>>alice@mixgate>>>traffic>>>uplink", "value": 1200},
			{"name": "user>>>alice@mixgate>>>traffic>>>downlink", "value": 4800},
			{"name": "user>>>unknown>>>traffic>>>downlink", "value": 999}
		]
	}`)
	idx := map[string]clientMeta{
		"alice@mixgate": {ClientID: 42, InboundID: 9},
	}
	agg := ParseStatsQueryJSON(sample, idx)
	st, ok := agg[42]
	if !ok {
		t.Fatalf("expected stats for client 42")
	}
	if !st.IsDelta || st.TxBytes != 1200 || st.RxBytes != 4800 || !st.Online || st.InboundID != 9 {
		t.Fatalf("unexpected parsed stats: %+v", st)
	}

	ips := ParseOnlineIPListJSON([]byte(`{"name":"user>>>alice@mixgate>>>online","ips":{"1.2.3.4":1700000001,"5.6.7.8":1700000002}}`))
	if len(ips) != 2 || ips[0] != "1.2.3.4" || ips[1] != "5.6.7.8" {
		t.Fatalf("unexpected parsed online IPs: %v", ips)
	}
}

func TestXrayVersionValidationAndURL(t *testing.T) {
	v, err := ValidateXrayVersion("v26.11.9")
	if err != nil || v != "v26.11.9" {
		t.Fatalf("expected valid version v26.11.9, got %q err=%v", v, err)
	}
	if _, err := ValidateXrayVersion("bad;version"); err == nil {
		t.Fatalf("expected invalid version error")
	}
	dlURL, err := BuildXrayReleaseURL("v25.1.30", "amd64")
	if err != nil || dlURL != "https://github.com/XTLS/Xray-core/releases/download/v25.1.30/Xray-linux-64.zip" {
		t.Fatalf("unexpected download url: %q err=%v", dlURL, err)
	}
	if parsed := ParseXrayVersionOutput("Xray 26.11.9 (Xray, Penetrates Everything.)"); parsed != "v26.11.9" {
		t.Fatalf("unexpected parsed xray version: %q", parsed)
	}
}

func TestReconcileUsesTmpJSONAndFormatFlag(t *testing.T) {
	dir := t.TempDir()
	mockBin := filepath.Join(dir, "mock-xray.sh")
	logFile := filepath.Join(dir, "invocations.log")
	script := "#!/usr/bin/env bash\necho \"$*\" >> \"" + logFile + "\"\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-test\" ]; then\n    exit 0\n  fi\ndone\nsleep 2\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock binary: %v", err)
	}

	mgr := NewManager(dir, mockBin, 10085)
	defer mgr.StopAll()

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "vless-test",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 0,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
	}

	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read invocation log: %v", err)
	}
	text := string(rawLog)
	if !strings.Contains(text, "run -test -format json -c "+filepath.Join(dir, "xray.tmp.json")) {
		t.Fatalf("missing expected test invocation in log: %s", text)
	}
	if !strings.Contains(text, "run -format json -c "+filepath.Join(dir, "xray.json")) {
		t.Fatalf("missing expected run invocation in log: %s", text)
	}
}
