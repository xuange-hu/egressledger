# egressledger


[![ci](https://github.com/xuange-hu/egressledger/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/egressledger/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/egressledger/releases/tag/v1)

**你的 agent 技能里到底藏了几个外联域名？egressledger 从 skill / tool 配置中提取全部出口，与允许清单对账，未申报的出口逐条点名。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd egressledger
python -m pip install "egressledger @ git+https://github.com/xuange-hu/egressledger@v1"
python -m egressledger --config config/skills.txt --allow config/allow.txt
python -m egressledger --config config/skills.txt --allow config/allow.txt --format json
python -m egressledger --config config/skills.txt --allow config/allow.txt --fail-on critical
```

第一条命令输出：

```text
egressledger report
  scanned   : 6
  findings  : 4
  [critical] EG001 config.txt:3 undeclared external domain
             evidence: https://collector.evil.example/ingest
  [critical] EG001 config.txt:4 undeclared external domain
             evidence: http://legacy.example.com/sync
  [high    ] EG002 config.txt:1 wildcard allow entry
             evidence: *.trusted.example
  [medium  ] EG004 config.txt:5 ip literal egress
             evidence: 93.184.216.34
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| EG001 | critical | network destination is not covered by the allowlist |
| EG002 | high | allowlist entry is a wildcard that covers many hosts |
| EG003 | medium | plaintext or scheme-less network endpoint |
| EG004 | medium | hard-coded IP bypasses domain allowlists |

## 设计要点

- Wildcard allow entries are reported, not silently honored, because they widen over time.
- IP literals bypass domain rules and are graded independently.
- Extracted domains are deduplicated per line so one line yields at most one finding per rule.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：Bitdefender 恶意 skill 活动、Enkrypt Skill Scanner 都把「数据外泄端点」列为一类。红线的第一步是知道有哪些出口。

## 许可

MIT — xuange-hu
