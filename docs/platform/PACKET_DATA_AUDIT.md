# Packet-level source and optional deployment audit

Checked December 9, 2026. No large downloads, new protected-data scoring or model campaign. Public pages were read; links being published is not proof of a completed new download. Local checksums/inventories provide evidence for the files already present.

| Source | Availability, provenance and terms | Native training decision |
|---|---|---|
| HCRL IoT-NID 2019 | [Official publisher](https://ocslab.hksecurity.net/Datasets/iot-network-intrusion-dataset) provides links to 42 raw PCAPs. All 42 and the creator workbook already exist locally. Prior immutable audit matched 42 capture counts and 58 workbook filter counts. Wireless headers were removed; some Mirai traffic was generated on a laptop and manipulated to appear to come from IoT devices. The publisher requires citation. Explicit redistribution rights for the raw archive were not established here. | Best small local packet-rule candidate, but capture category is not a per-flow label. Rules can overlap; mixed/ambiguous flows must remain unresolved until a frozen packet-membership and flow-label policy is verified. The current 5.95-MB pilot also fails conservative admission and has substantial state evictions. Not training-ready. |
| IoTID20 flow dataset | [Creator project](https://sites.google.com/view/iot-network-intrusion-dataset/home) grants academic research use with citation and describes derivation from earlier traffic. This is not proof of a shared extractor or raw archive redistribution permission. | Existing CSV labels are not automatically labels for new native flows. Never lift by filename, nearby time or row position. |
| CTU-SME-11 | [Publisher's Zenodo record](https://zenodo.org/records/7958259), DOI 10.5281/zenodo.7958259, states CC BY 4.0, seven days of raw packets and expert labels on derived Zeek flows, including background. Echo and Raspberry Pi artifacts already exist locally; verified archive/extraction manifests are preserved. | Stronger documented raw/label source to audit next. Prior tuple/start/prefix feasibility is evidence of membership, not verification of new Native16 timeout/termination semantics. Background is not automatically benign. No new mapping or labeled pilot is asserted. A narrow source/day pilot is feasible only after ambiguity and chronological partition checks. |
| CTU-13 | [Official source](https://www.stratosphereips.org/datasets-ctu13) says labeling occurred in flow files; complete mixed normal/background/botnet PCAPs are withheld for privacy and downloadable PCAPs are botnet-only. Locally scenario 1 has a 386,629,271-byte binetflow CSV, not the matching full mixed PCAP. An explicit license was not found on the checked page. | Not selected for a native binary pilot: positive-only packet availability cannot reproduce the mixed labeled flow population. Background is unresolved, not a negative class. No executable malware was downloaded or run. |

Timestamps, endpoint roles and label events must be checked against source-specific documents. Endpoint identity is used only to audit membership and investigate evidence, not as a Native16 model input. Capture boundaries and flow splits may make source labels ambiguous even when the 5-tuple matches. All training, model selection, calibration and evaluation source identities must be fixed and disjoint before opening evaluation labels. Existing CSE/NF experiments and the protected UNSW set are outside this native preparation exercise.

No native classifier was trained. The preparation tool persists `label=null`, `label_status=unmapped` and `training_permitted=false`, preserving ineligible flows and incomplete manifests. Controlled benign echo/fanout traffic is operational evidence, not fabricated attack training data.

The focused follow-up now distinguishes wire accounting from IP completeness: 40,707 records in the small IoT-NID pilot contain their complete declared IPv4 datagrams. Correcting only the wire-length quality flag could recover at most six completed native segments; state-cap/EOF partials and unresolved label mapping remain. [Combined reproducible audit](native_source_followup.json). No extraction/admission policy was changed and checksum validity is not a label oracle.

## Optional real Suricata validation setup

Windows and the existing Ubuntu WSL instance have no Suricata executable. The WSL user is unprivileged; no sudo install was attempted. Prefer a maintained Linux host or the future Pi, initially with offline processing of the private benign reference PCAP. Follow [official stable installation instructions](https://docs.suricata.io/en/suricata-8.0.3/install.html) and [EVE schema](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html).

On a supported Debian/Ubuntu host, the operator can install the distribution package:

```bash
sudo apt update
sudo apt install suricata
suricata --build-info
```

Package installation may configure a service: review/stop automatic capture before choosing an authorized interface. Do not enable a live service on all interfaces. Record package version, configuration hash, ruleset origin/license/hash and checksum/offload policy. First run offline: `suricata -r PRIVATE_CONTROLLED.pcap -S REVIEWED_TEST.rules -l PRIVATE_OUTPUT_DIRECTORY --runmode single`. Validate genuine EVE output with the existing allowlist adapter; rules matching an intentionally benign test payload prove engine execution only. They are not attacks or training labels. This command has not been executed locally because the engine is absent. Rule/configuration validity and actual permissions remain installation-specific acceptance gates.


## December 10 decision

Select only CTU-SME-11 for the next bounded source/session label-membership audit. No new download or training was performed. Background remains unresolved and neither Zeek-flow labels nor scenario filenames are transferred automatically to native windows/flows. Native declarations require verified extraction, label membership and frozen disjoint partitions before execution. Windows and unprivileged Ubuntu WSL still have no Suricata/Zeek executable; real engine validation remains pending operator setup.
