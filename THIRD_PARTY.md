# Third-party material

## ThreatDefence/agentic-attack-detections

https://github.com/ThreatDefence/agentic-attack-detections, commit 19e7f5e98dc23261f237b7686ea1fdb6b0b34855, MIT license.

Taken and adapted:

- values of the WAF rules 1000140-1000143 in `kit/rules/common.conf` and of `kit/secops/framework_signature.yaral`
- the idea and the numbers of `agent-rhythm` in `kit/elk/install.py` and of `kit/secops/agent_reads_api.yaral`

```
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Published indicators

Only values and behaviour, no code:

- **Unit 42 (Palo Alto Networks)**, "ARTEX Agentic AI Framework Used to Abuse Exposed APIs and Probe Identity Providers": https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel. Used for part of rules 1000140, 1000141 and 1000144, and for `canary_login` and `spec_then_api`.
- **FBI**, FLASH-20261113-001, TLP:CLEAR: https://www.ic3.gov/CSA/2026/261113.pdf. Used for `ai_service_call`, `script_file` and `sequential_records`.
