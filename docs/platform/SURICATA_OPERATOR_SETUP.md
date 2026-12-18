# Operator-only Suricata setup: offline integration first

Status checked December17: Ubuntu WSL uses systemd, uid1000, and no Suricata binary. Nothing below has been executed by the agent. These privileged installation/service changes require the operator; they are not part of application startup.

For this observed systemd environment, review this sequence in Ubuntu **before installation**. It leaves the service masked; no interface/live service is enabled. If a command fails or an existing engine/unit configuration requires review, stop rather than substituting a root-run application.

```bash
# Inspect first. If an existing engine is running, review it before continuing.
ps -p 1 -o comm=
pgrep -a suricata || true
systemctl list-unit-files suricata.service

# Operator action only. Mask before installing, not after auto-start.
sudo systemctl mask --now suricata.service
state="$(systemctl is-enabled suricata.service 2>/dev/null || true)"
test "$state" = masked || { echo 'STOP: service is not masked'; exit 1; }
sudo apt-get update
sudo apt-get install --no-install-recommends suricata
systemctl is-enabled suricata.service  # expected masked; nonzero exit is normal
systemctl is-active suricata.service || true  # expected inactive
pgrep -a suricata || true  # must show no running capture engine
suricata -V
```

These commands use the operator's configured Ubuntu repositories; record the actual installed version, not an assumed latest release. Do not add a PPA automatically. See [official Ubuntu installation](https://docs.suricata.io/en/latest/install/ubuntu.html). On another WSL/init environment this recipe is not automatically applicable. Existing administrator service policies must not be overwritten. [Debian service-policy documentation](https://manpages.debian.org/bookworm/init-system-helpers/invoke-rc.d.8.en.html) describes package-maintainer activation policy; use an operator-reviewed policy if systemd masking is unavailable.

Keep live capture disabled. Use an existing private, authorized loopback reference PCAP with the known benign test payload; substitute its verified path below. Do not select Wi-Fi/LAN traffic.

```bash
pcap='/mnt/d/PATH_TO_OWNED_PRIVATE_CONTROLLED.pcap'
out="$(mktemp -d "$HOME/autoshield-suricata-offline-XXXXXX")"
printf '%s\n' 'alert tcp any any -> any any (msg:"AutoShield benign integration marker"; content:"AutoShield benign reference"; sid:9900001; rev:1;)' > "$out/benign-test.rules"
sha256sum "$pcap" "$out/benign-test.rules" /etc/suricata/suricata.yaml > "$out/provenance.sha256"
suricata -V > "$out/engine-version.txt"
suricata -T -c /etc/suricata/suricata.yaml -S "$out/benign-test.rules" -l "$out"
suricata -r "$pcap" -c /etc/suricata/suricata.yaml -S "$out/benign-test.rules" -l "$out" --runmode single -k none
```

`-k none` is an explicit checksum-verification exception for this owned-loopback integration test; record it with configuration/provenance. It is not a deployment recommendation or accuracy experiment. Confirm the selected configuration enables EVE alert output, and preserve engine errors, unsupported-linktype errors or no-match outcomes. Never manufacture EVE output if execution fails.

After genuine execution, ingest the actual `eve.json` through the existing authorized `suricata_eve_v1` source in `offline_pcap` mode. Verify sid9900001, source hashes, the engine/config/rule identity, persisted signature evidence and incident linkage. This marker matches intentionally benign traffic: it proves the integration path, not malicious detection, ML qualification or ground-truth labels. Do not unmask/start a live service for this validation.
