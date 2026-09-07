---
title: sysai
type: Developer Tool
projectURL: sysai
descriptionShort: A kernel-aware AI system agent that observes OS activity at the lowest available level and answers natural language questions about the live machine.
descriptionLong: sysai watches operating system activity through the lowest interface each platform offers, using eBPF on Linux, the Endpoint Security Framework on macOS, and ETW on Windows, then reasons about what it sees with an LLM. It answers questions about the running machine in plain language, such as which processes spawned in the last minute or whether anything is connecting to external addresses, and it can carry out tasks like scanning local ports. A monitor mode watches continuously and raises alerts on suspicious activity, for example a process running from a temporary directory under a hidden name. The provider and model are selectable at the command line rather than fixed.
viewCodeUrl: https://github.com/Vedanshu7/shell-gpt
viewProjectUrl:
projectImg: /project-image/sysai.svg
technologies:
  - Go
  - eBPF
  - Docker
---

This file describes the project for vedanshujoshi.com. Pushing it triggers the
site webhook, which upserts the entry above into the portfolio.
