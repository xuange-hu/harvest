# harvest


[![ci](https://github.com/xuange-hu/harvest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/harvest/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/harvest/releases/tag/v1)

**今天被采集的加密流量,量子成熟后可以回头解密。harvest 用「留存年数 × 算法抗量子性 × 敏感度」三维矩阵,算出哪些数据流现在就必须迁移。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd harvest
python -m pip install "harvest @ git+https://github.com/xuange-hu/harvest@v1"
python -m harvest --streams config/streams.json
python -m harvest --streams config/streams.json --format json
python -m harvest --streams config/streams.json --fail-on critical
```

第一条命令输出：

```text
harvest report
  scanned   : 4
  findings  : 3
  [critical] HV001 streams.json:1 decade-long sensitive data on classical crypto
             evidence: stream=customer-archive years=12 algo=RSA-2048 sensitivity=high
  [medium  ] HV003 streams.json:2 PQC without hybrid mode
             evidence: stream=telemetry algo=ML-KEM-768 hybrid=false
  [medium  ] HV004 streams.json:4 unknown algorithm cannot be assessed
             evidence: stream=opaque-feed algorithm=<empty>
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| HV001 | critical | data kept at least ten years at high sensitivity is protected by classical crypto |
| HV002 | high | medium-or-higher sensitivity data kept seven years still uses classical crypto |
| HV003 | medium | a post-quantum algorithm is used without a classical hybrid component |
| HV004 | medium | algorithm is absent or unrecognised, so risk cannot be ruled out |

## 设计要点

- Risk is a monotone function of retention, sensitivity and algorithm class — no opaque numeric score that a reader cannot reproduce.
- Unknown algorithms are a finding, not a skip: an unassessable stream cannot be declared safe.
- Hybrid mode is required even for PQC streams because lattice confidence margins are narrowing.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：多份 12 月简报强调 harvest-now, decrypt-later；数据一旦长期留存,事后补丁无法撤销风险。ttlbreach 只看单系统留存越界,harvest 把留存与算法强度交叉。

## 许可

MIT — xuange-hu
