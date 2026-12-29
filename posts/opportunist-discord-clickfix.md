---
id: opportunist-discord-clickfix
title: "Investigating a Fake Recruitment Attack: Discord Cache, ClickFix and Windows Forensics"
date: 2026-12-29
tag: Windows Forensics
labPlatform: Hack The Box
tags: ["Discord", "ClickFix", "ChromeCacheView", "RunMRU", "PowerShell", "Prefetch", "Scheduled Tasks", "SRUM", "Volatility 3", "Social Engineering"]
readTime: 12
views: 0
private: false
excerpt: "Follow a fake recruitment conversation from cached Discord messages to a ClickFix execution chain, persistence artifacts and memory-based network evidence."
related:
  - iconcache-db-shared-folders-usb-evidence
  - cyberchef-powershell-base64-xor
  - wordpress-web-shell-sof-elk
---

**Tags**  Discord · ClickFix · ChromeCacheView · RunMRU · PowerShell · Prefetch · Scheduled Tasks · SRUM · Volatility 3 · Social Engineering

## Summary

How does a conversation with a recruiter turn into a compromised workstation?

In this walkthrough, we'll investigate **Opportunist**, a retired Hack The Box Sherlock lab that I solved in July 2026. We start with a Windows workstation belonging to a DevOps engineer who reported suspicious activity after interacting with a supposed recruiter. The lab scenario states that the security team isolated the workstation and collected a memory image and forensic artifacts.

Instead of jumping straight into the memory dump, we'll work backwards from the user's account of the incident. We'll recover the conversation from Discord's cache, find the suspicious browser visit, examine the Windows artifacts that follow it, and finish by correlating disk evidence with a process and network connection in memory.

This is an educational lab, not a real customer engagement. Live-looking destinations and executable payload contents are not provided as clickable links or runnable code. The selected screenshots are original lab observations. The recovered scripts and binaries were examined as evidence; readers should not execute them.

## 1. Where can we recover the conversation?

The victim reported interacting with a recruiter. Since Discord maintains a local Chromium-based cache, let's start there. Working from the collected forensic copy, we can navigate to:

```text
C:\Users\<user>\AppData\Roaming\discord\cache\Cache_Data
```

![Discord's cache directory contains data and cache entry files.](/assets/img/opportunist-discord-clickfix/01-discord-cache.png)

*The Discord cache directory in the collected Windows evidence.*

Files such as `data_0` and `f_000001` do not immediately tell us what their contents represent. We need a way to map cached objects back to their original request URLs. In this lab, I opened the copied cache with **ChromeCacheView**. The tool recognised a number of Discord API responses, including requests to `/api/v9/channels/<channel_id>/messages?limit=50` with an `application/json` content type.

![Selecting cached Discord message responses in ChromeCacheView.](/assets/img/opportunist-discord-clickfix/02-cache-message-responses.png)

*The selected cached message responses. Export the cached content, not just the displayed list of entries.*

With the relevant responses selected, let's use **Copy Selected Cache Files To...** to export them to a separate working directory. Retaining the website directory structure helps keep messages from different channels separate; several responses may have the same generic filename.

![Exported JSON responses grouped by Discord channel identifier.](/assets/img/opportunist-discord-clickfix/03-exported-channels.png)

*The exported responses appear under their respective channel IDs.*

A cache is not a complete server-side message history. We cannot assume it contains every message, attachment or edit. Preserve the raw exported JSON and document its source and hash before creating any derived transcript. Depending on the Discord version, cache format and acquisition, a particular cache viewer may or may not be able to recover the same objects.

## 2. Turning the JSON into a readable conversation

The exported responses contain message content, timestamps, channel and message IDs, and author information. Reading a raw JSON array makes the exchange difficult to follow, especially when the messages are stored newest first.

![Raw Discord message JSON recovered from the cache and opened in Notepad.](/assets/img/opportunist-discord-clickfix/17-raw-message-json.png)

*The raw JSON exposes the message content, timestamps, author and channel metadata, but it is difficult to read as a conversation.*

To make this easier, I wrote a small PowerShell parser. It normalizes timestamps to UTC, puts the messages in chronological order, and produces a readable transcript alongside optional CSV metadata for later correlation.

The tool is available as an open-source project: [Discord Message Parser](https://github.com/peli-rufus/discord-message-parser).

Here is how we can use it against one exported response:

```powershell
.\Format-DiscordMessages.ps1 -InputPath "C:\Cases\evidence\messages.json" -OutputPath "C:\Cases\output\messages_readable.txt" -CsvPath "C:\Cases\output\messages_metadata.csv"
```

The script does not access Discord or acquire messages itself. It only formats the JSON we already recovered. This distinction matters: the transcript is derived evidence, so retain the original cache and JSON for validation.

Let's see what the resulting transcript tells us.

![Chronological transcript of the recruitment conversation produced by the parser.](/assets/img/opportunist-discord-clickfix/18-readable-transcript.png)

*The original parser output shows the recruitment pretext developing into the verification request. The invitation address is historical lab evidence; do not visit it.*

The following table summarizes the exchange from the lab, with the invitation URL omitted:

| Timestamp (UTC) | Observation |
| --- | --- |
| 28 Nov 2025, 12:29:07 | A supposed recruiter from TalentBridge contacts the engineer, specifically mentioning his Kubernetes experience and updated LinkedIn profile. |
| 28 Nov, 12:30 | The recruiter describes a remote-friendly Senior DevOps Lead role at a Berlin startup, with an attractive salary and vacation allowance. |
| 28 Nov, 12:30–12:31 | When asked which company, the recruiter says the startup is in stealth mode and offers more information through a private Discord recruitment server. |
| 29 Nov, 07:14:57 | An invitation arrives with instructions to complete a verification step before joining the recruitment server. |

What I found interesting here was how ordinary the conversation looked at first. The recruitment pretext was already established before the suspicious verification request appeared.

This gives us a lead, not proof of execution. A message can be delivered without its link being opened. Let's see whether there is independent evidence that the engineer actually visited the invitation page.

## 3. Did the engineer visit the verification page?

The browser history contains entries for a domain resembling a Discord invitation site, with the page title **Discord - Verification Required**. The relevant recorded visit is at **07:17:25.533 on 29 November 2025**. The recovered messages and browsing activity therefore support the conclusion that the invitation was followed.

![Browser history showing the verification page entries and visit timestamp.](/assets/img/opportunist-discord-clickfix/14-verification-page-history.png)

*The highlighted browser history records show the verification page title and the recorded visit time of 07:17:25.533.*

This is the point where the recruitment scheme becomes a **ClickFix** scenario. ClickFix relies on persuading the user to execute an untrusted command under a seemingly legitimate pretext, such as human verification or troubleshooting. Simply seeing a verification page in history does not prove that the user executed anything.

So, if the page instructed someone to use the Windows Run dialog, which artifact could help us check whether a command was entered?

## 4. RunMRU: what was entered into the Run dialog?

The current user's registry hive, `NTUSER.DAT`, is a useful place to look for user interaction artifacts. In the lab we examined the following key in Registry Explorer:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

RunMRU records commands entered through the Windows Run dialog. At **07:17:38**, the key's last-write timestamp was recorded and its most recent entry contained an encoded PowerShell argument.

We can use [CyberChef](https://gchq.github.io/CyberChef/) offline to inspect Base64 text and interpret its UTF-16LE encoding, without executing the command. The decoded content showed a PowerShell download-and-execute operation referencing a Pastebin-hosted script. The second-stage script, as observed in the lab, was designed to retrieve an executable and write it under the user's temporary directory as `sysupdate.exe`.

![Registry Explorer showing the RunMRU entry and CyberChef decoding the recovered PowerShell argument.](/assets/img/opportunist-discord-clickfix/15-runmru-cyberchef.png)

*Registry Explorer shows the RunMRU last-write time and most recent entry; CyberChef shows how the encoded argument was decoded for analysis. The screenshot is historical lab evidence, not a command to run.*

![Recovered second-stage PowerShell script as captured in the original lab investigation.](/assets/img/opportunist-discord-clickfix/16-second-stage-script.png)

*The historical screenshot shows the second-stage script referencing an executable saved as sysupdate.exe in the user's temporary directory. This gives us a filename to pivot on in the Prefetch evidence; the script alone does not prove the executable ran.*

The command and script contents are not reproduced as runnable code here. In a real investigation, we'd analyse a preserved copy in an isolated environment rather than retrieving live code from a suspicious destination.

At this point, the timing is compelling: the verification-page visit appears about 13 seconds before the RunMRU last write. But RunMRU is evidence of a command being entered, not independent proof that the payload executed successfully. We need evidence from the host to establish what happened next.

## 5. Prefetch: did the executable run?

Windows Prefetch can record executable names, run counts, last-run times and file references associated with program startup. In this lab I examined parsed Prefetch data using Eric Zimmerman's tooling.

Let's look for the filename observed in the second-stage script.

![Prefetch shows SYSUPDATE.EXE and file references associated with its startup.](/assets/img/opportunist-discord-clickfix/05-sysupdate-prefetch.png)

*SYSUPDATE.EXE has a recorded run count of one and a last-run time of 07:17:39 on 29 November.*

The entry provides independent execution evidence for `SYSUPDATE.EXE`, closely following the RunMRU entry. Its referenced files include an executable named `svchost.exe` under the user's temporary directory, a PowerShell script named `updater.ps1` under the roaming profile, and `schtasks.exe`.

These references provide useful leads. They do **not** on their own prove that SYSUPDATE.EXE created each file or spawned each process. We would need process creation telemetry, file-system records or additional evidence to establish those relationships.

Looking at the PowerShell Prefetch entries gives us more context:

![PowerShell Prefetch file references include suspicious user-profile paths.](/assets/img/opportunist-discord-clickfix/06-powershell-prefetch.png)

*PowerShell references include updater.ps1, sysdata.tmp, sysupdate.exe and a winlogon.exe file in the roaming profile.*

A name such as `winlogon.exe` is normally associated with Windows, but its location matters. A copy found in a user's roaming profile is considerably more suspicious than the legitimate system binary. A separate Prefetch entry records WINLOGON.EXE at **07:17:40**, with a run count of one.

![WINLOGON.EXE Prefetch record showing a run at 07:17:40.](/assets/img/opportunist-discord-clickfix/07-winlogon-prefetch.png)

*The recorded last-run time adds another execution lead. A Prefetch filename hash is not a cryptographic hash of the executable.*

Let's now follow the persistence clues before returning to the memory image.

## 6. Persistence: scheduled task and registry Run key

One of the interesting references was `updater.ps1`. Examining the scheduled task XML revealed an action that runs PowerShell with a script located in the affected user's roaming profile. The task configuration identifies that user as its principal.

![Scheduled task XML showing PowerShell as the configured action and the affected lab user as its principal.](/assets/img/opportunist-discord-clickfix/04-scheduled-task.png)

*The configured action references updater.ps1. Hidden execution and execution-policy bypass arguments make this entry worth investigating in context.*

A scheduled task definition proves that a task is configured to perform an action. It does not independently prove the task ran, so review triggers, task history, process creation telemetry and relevant file timestamps before asserting execution.

We also examined the user's registry Run key:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

![Registry Run key with a suspicious Realtek-labelled value pointing into the user profile.](/assets/img/opportunist-discord-clickfix/09-run-key.png)

*The displayed Run key was last modified at 07:17:50. The value named Realtek HD Audio Universal Service references SecurityHealthSystray.exe under the user's roaming profile.*

The value name presents itself as ordinary audio software, yet points to an executable under `AppData\Roaming\Microsoft\Protect\`. That inconsistency is a strong reason to examine it further. It is a separate persistence lead from the roaming `winlogon.exe`, and the key's last write is not an individual timestamp for every value.

Both artifacts show how execution could survive beyond the initial browser interaction. To determine whether an individual mechanism ran, we'd correlate with task and logon events and the executable's own execution artifacts.

## 7. SRUM: what network usage is recorded?

The System Resource Usage Monitor database, commonly located at `C:\Windows\System32\sru\SRUDB.dat`, can help identify network usage associated with applications and users. Here, a parsed SRUM network usage record associates a suspicious executable named `svchost.exe` in the user's temporary directory with network transfer counters.

![SRUM network usage record showing the suspicious svchost.exe path and byte counters.](/assets/img/opportunist-discord-clickfix/08-srum-network-usage.png)

*The displayed record attributes 42,801 received bytes and 297,708 sent bytes to the application path and user SID.*

This supports network activity associated with that executable path. It does not establish what the content was, where the data went, or whether sensitive information was exfiltrated. Network flow records, proxy or firewall logs, endpoint telemetry and packet captures would be useful for further scoping.

What can we independently recover from the memory image?

## 8. Memory forensics: a suspicious established connection

Using Volatility 3, let's examine network endpoint objects in the collected memory image. The lab used the `windows.netstat` plugin; the exact launcher can vary depending on how Volatility is installed.

```bash
vol3 -f mem.vmem -r pretty windows.netstat
```

![Volatility 3 netstat output highlighting a winlogon.exe connection and PID.](/assets/img/opportunist-discord-clickfix/10-volatility-netstat.png)

*PID 3816, winlogon.exe, is associated with an ESTABLISHED TCP connection from 172.16.150.129 to 172.16.150.130:6606 at a recorded creation time of 07:17:43 UTC. These are private lab addresses.*

This connection is suspicious in the context of the earlier artifacts: the roaming-profile path, the abnormal execution sequence and the preceding ClickFix activity. An established connection confirms the network state represented by the memory object; it does not reveal the session contents or prove the destination is a command-and-control server in isolation.

We can narrow the investigation to PID 3816 and attempt to recover file objects associated with it. In a real case, I'd also validate the process image path and identity with additional process metadata, because a process name alone is not sufficient.

```bash
vol3 -f mem.vmem -r csv windows.dumpfiles --pid 3816
```

![Volatility dumpfiles output listing an extracted winlogon.exe image section.](/assets/img/opportunist-discord-clickfix/11-volatility-dumpfiles.png)

*The output contains a recoverable file image named winlogon.exe. Treat the extracted bytes as untrusted evidence and do not execute them.*

Next, compute a SHA-256 digest of the specific recovered file. The screenshot below documents the hash calculation:

![SHA-256 calculation for the recovered winlogon.exe image.](/assets/img/opportunist-discord-clickfix/12-sha256.png)

*Hashing the recovered memory-derived file supports repeatable identification. A memory-extracted image is not necessarily byte-identical to the original disk file.*

A hash-only reputation lookup from the lab write-up showed that 52 of 69 security vendors flagged the recovered sample, with a common threat label referring to AsyncRAT/MSIL.

![VirusTotal reputation result from the time of the lab investigation.](/assets/img/opportunist-discord-clickfix/13-hash-reputation.png)

*The historical VirusTotal result strengthens the malware hypothesis, but vendor consensus and family labels are not definitive attribution or proof of every alleged capability.*

The combined host, memory and reputation evidence supports treating the user-profile executable and its network connection as malicious. We still cannot infer the exact commands received, the information accessed or the extent of exfiltration from these screenshots alone.

## Investigation timeline

The table consolidates the recorded times without inventing precision. The recovered Discord transcript and Volatility connection explicitly show UTC; timestamps from browser and Windows artifact views are shown as displayed. In an actual engagement, confirm every tool's timezone conversion before treating cross-source intervals as exact.

| Date/time shown | Source | Finding |
| --- | --- | --- |
| 28 Nov 2025 12:29:07 UTC | Discord message cache | Recruitment-themed outreach. |
| 29 Nov 2025 07:14:57 UTC | Discord message cache | Invitation and verification request received. |
| 29 Nov 07:17:25.533 | Browser history | Impersonated Discord verification page visited. |
| 29 Nov 07:17:38 | NTUSER.DAT / RunMRU | Key modified; encoded PowerShell entry observed. |
| 29 Nov 07:17:39 | Prefetch | SYSUPDATE.EXE run recorded. |
| 29 Nov 07:17:40 | Prefetch | WINLOGON.EXE run recorded. |
| 29 Nov 07:17:43 UTC | Volatility netstat | Established network connection linked to winlogon.exe, PID 3816. |
| 29 Nov 07:17:50 | NTUSER.DAT / Run | Run key last write; suspicious masquerading value present. |
| Time not established here | Scheduled task XML, SRUM, memory extraction | Configured persistence, application network counters and recovered file evidence. |

## Takeaways for defenders

The most useful outcome isn't the individual filename or domain. It is the way the incident was reconstructed across sources.

- **Detect behavior in context.** An encoded script interpreter launched shortly after suspicious browser activity is a stronger investigation lead than an encoded command alone. Correlate unusual process ancestry, user-profile paths, network connections and endpoint events.
- **Follow persistence leads.** Review new or modified scheduled tasks and registry autoruns, especially when value names resemble trusted software but target executables outside expected locations.
- **Don't confuse a traffic counter with a data theft verdict.** Network byte counts can guide further investigation, but use corroborating evidence to assess what was transferred.
- **Preserve evidence before remediation.** In a comparable real-world incident, coordinate containment, preserve endpoint and identity telemetry, review access and sessions, and scope other devices before closing the case.
- **Expand security awareness beyond corporate email.** Recruitment lures, interview tools and verification pages deserve attention alongside conventional phishing training.

This lab also reminds us why recruitment-themed social engineering matters beyond a training environment. In its **3 November 2026** report about the **29 October 2026** incident, Binance attributed part of a wider intrusion to an engineer being compromised through a fraudulent recruitment process involving a malicious coding assignment. The company reported approximately USD 6.34 billion in impacted digital assets. That's a separate real-world incident, not an attribution of the HTB lab to the same threat actors.

## Further reading and tools

- [Hack The Box](https://www.hackthebox.com/) — Opportunist Sherlock (retired).
- [Discord Message Parser](https://github.com/peli-rufus/discord-message-parser) — the PowerShell utility developed for this workflow.
- [ChromeCacheView](https://www.nirsoft.net/utils/chrome_cache_view.html)
- [Eric Zimmerman's PECmd](https://github.com/EricZimmerman/PECmd) and [SRUM parser](https://github.com/EricZimmerman/Srum)
- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [Binance's October 2026 initial investigation](https://www.binance.com/en/blog/community/3229153443759566763)

