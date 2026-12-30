---
id: data-carving-foremost
title: "Beyond File Extensions: Data Carving and Binary Recovery in Digital Forensics"
date: 2026-12-30
tag: Disk Forensics
tags: ["Data Carving", "Foremost", "File Signatures", "FAT12", "SHA-256", "Static Analysis", "CryptnetUrlCache"]
readTime: 9
views: 0
private: false
excerpt: "Delete a file from a controlled FAT image, carve its bytes with Foremost, verify the recovery and learn to identify extensionless binary artifacts."
related:
  - iconcache-db-shared-folders-usb-evidence
  - opportunist-discord-clickfix
  - cyberchef-aes-powershell-unpacking
---

## Summary

When investigating a compromised workstation, what happens if the file we're looking for is no longer present in its original location? Or if we find something that has no useful filename or extension?

These are slightly different problems, but both require us to look beyond what the file system calls a file and examine its actual contents.

In this article, we'll use **Foremost** to recover a deliberately deleted JPEG from a controlled disk image, verify the result using SHA-256, and then use the same evidence-first approach to identify an extensionless Windows executable. The demonstrations use independently created or benign sample data, not evidence from a real client engagement.

## 1. What is file carving?

A file system normally maintains information about the files it stores: their names, locations, sizes and other metadata. If a file is deleted, some of that information may be removed or marked as available for reuse, even while its bytes remain on the storage medium.

**File carving** is the process of extracting files from raw data by recognising patterns and structures associated with file formats, rather than relying on their directory records.

Take a JPEG, for example. JPEG images start with the two bytes `FF D8` and end with `FF D9`. A carving tool can search a disk image for candidate JPEG data and use the format's structure to determine what to extract. A signature alone is not proof that the entire file is intact.

The distinction matters:

| Approach | What it relies on |
|---|---|
| File system recovery | Surviving file system metadata, such as directory entries and allocation records |
| File carving | File signatures and internal structures in the underlying data |
| File type identification | The content of an existing file, regardless of its name or extension |

These approaches complement each other. Where filesystem metadata is available, we should preserve it rather than discard it.

## 2. Creating a controlled disk image

To demonstrate genuine deleted-file recovery, we'll create a small FAT12 image, copy a known file into it, delete the file, and attempt to recover it.

The experiment uses Foremost 1.5.7 and GNU mtools 4.0.48. Mtools lets us create and access a FAT file system without mounting it.

On Kali or Debian-based Linux, these tools can be installed with:

```bash
sudo apt install foremost mtools
```

Choose or create a benign JPEG called `evidence.jpg` in a new working directory. This is our known reference file, not a file from an investigation. Calculate its original hash:

```bash
sha256sum evidence.jpg
```

Next, create an empty 1,474,560-byte image and format it as a FAT12 floppy image:

```bash
dd if=/dev/zero of=carving-demo.dd bs=512 count=2880
mformat -i carving-demo.dd -f 1440 ::
mcopy -i carving-demo.dd evidence.jpg ::EVIDENCE.JPG
mdir -i carving-demo.dd ::
```

These commands are for the newly created **disposable lab image only**. Never format or write to original evidence.

The directory listing from the demonstration shows the JPEG exists in the file system.

```text
EVIDENCE JPG     13919
        1 file               13 919 bytes
```

## 3. Deleting the file

Let's delete the JPEG from our synthetic image, not the reference file outside it.

```bash
mdel -i carving-demo.dd ::EVIDENCE.JPG
mdir -i carving-demo.dd ::
```

The directory listing now reports:

```text
No files
1 457 664 bytes free
```

![Formatted transcript showing the actual directory listing before and after deleting the file.](/assets/img/data-carving-foremost/01-deletion.png)

*An excerpt of the recorded directory listing and deletion commands.*

But has all of the original data disappeared?

The FAT12 root directory entry begins at byte offset 9,728 in this particular image. Examining the first bytes of that entry after deletion reveals:

```text
e5 56 49 44 45 4e 43 45 4a 50 47 20
```

The leading byte `E5` indicates that this directory entry has been marked as deleted. The remaining filename bytes are consistent with the former name `EVIDENCE.JPG`. Examination of the FAT also confirmed that the former file's cluster range was marked free.

This is not yet proof that its contents survived. We'll need to examine the underlying bytes.

Before carving, record the hash of the **post-deletion image**:

```bash
sha256sum carving-demo.dd
```

In a real investigation, we would instead start with an acquired, verified forensic image, record the acquisition hash, and work on an appropriate copy. We would not create or delete files on the evidence itself.

## 4. Carving with Foremost

With a working copy of the disk image, we can instruct Foremost to search for JPEG files:

```bash
foremost -t jpg -i carving-demo.dd -o recovery-verified
```

- `-t jpg`: search for JPEG files.
- `-i`: specify the input image.
- `-o`: specify a new output directory, separate from the input.

Foremost produced a JPEG and an audit report. The report identified the following candidate:

```text
Num  Name (bs=512)   Size    File Offset
0    00000033.jpg    13 KB   16896

1 FILES EXTRACTED
jpg:= 1
```

![Formatted excerpt of the actual Foremost audit and byte comparison.](/assets/img/data-carving-foremost/02-carve-audit.png)

*Recorded Foremost output and verification result, formatted for readability.*

The offset is useful because it tells us where the identified file data begins in the input. Here, it is byte 16,896 (sector 33 with a 512-byte block size).

We can examine that location directly:

```bash
od -An -tx1 -N16 -j16896 carving-demo.dd
```

```text
ff d8 ff e0 00 10 4a 46 49 46 00 01 01 00 00 01
```

Notice `FF D8`, followed by a JPEG APP0 marker and the JFIF identifier. The filename in the carved output is generated by the tool; it is not the original filename recovered from the directory entry.

## 5. Validating the recovered file

Finding an image is one thing. Establishing that we recovered the entire original is another.

First, identify the carved file's type:

```bash
file recovery-verified/jpg/00000033.jpg
```

```text
JPEG image data, JFIF standard 1.01, baseline,
precision 8, 480x240, components 3
```

The file opens successfully and contains the synthetic image we created.

![Actual JPEG recovered by Foremost in the controlled experiment.](/assets/img/data-carving-foremost/recovered-evidence.jpg)

*The actual carved JPEG, generated by this experiment. No incident or customer data is included.*

Now compare the file hash against the known original:

```bash
sha256sum evidence.jpg recovery-verified/jpg/00000033.jpg
cmp evidence.jpg recovery-verified/jpg/00000033.jpg
```

Both files had the SHA-256 digest:

```text
5c4ee093921dcf4ee0909af19f7d25bc6aa4bbe89d9faed222f18d58c2c096f7
```

The byte-for-byte comparison also passed. Both files were 13,919 bytes. The recovered JPEG ends with `FF D9`.

Finally, recalculate the post-deletion input image hash. Before and after carving, it was:

```text
163b74405071f1cda57a53133872d7fb82c0df87503b4b51ff73e035bf64f568
```

So the experiment established that the deleted file's content had survived, that Foremost recovered it completely, and that carving did not change the input image. Your own image and file hashes will differ if you create a different fixture.

In a real case, we may not have the known original for comparison. We can still validate the recovered format, record its size and hash, compare it with trusted reference material where available, and document any signs of corruption or missing content.

## 6. Beyond the file extension: identifying an unknown binary

Not every file we need to examine will require carving. Sometimes a collected artifact is already present but stored with an opaque filename or no extension.

One example to consider in Windows is the URL cache maintained by the cryptographic services. An investigator may encounter paths resembling:

```text
C:\Users\<user>\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content
C:\Users\<user>\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData
```

The appropriate workflow is to preserve both directories, identify the actual file types, and examine associated metadata to establish which URL or cached object a file relates to. The presence of an entry does not establish execution or maliciousness.

To illustrate type identification without exposing any case material, I made an extensionless copy of a benign Windows PE executable already installed with Python's setuptools package. The file was not executed.

```bash
file cache-object
od -An -tx1 -N16 cache-object
```

```text
cache-object: PE32 executable for MS Windows 6.00 (console),
Intel i386, 5 sections

4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00
```

The first two bytes, `4D 5A` (MZ), suggest a DOS-compatible executable header. To confirm the Portable Executable (PE) format, read the four-byte little-endian pointer at offset `0x3C` and follow it to the PE signature.

In this sample, the pointer is `0x100`, where the bytes are `50 45 00 00` (PE followed by two null bytes). This is a stronger type check than simply seeing MZ.

We can then extract printable text from a forensic copy:

```bash
strings -n 6 cache-object
strings -e l -n 6 cache-object
```

The second command searches for little-endian 16-bit strings, which are common in Windows artifacts. Some ASCII strings observed in the benign sample included `GetModuleFileNameA`, `KERNEL32.dll` and `GetModuleHandleW`.

Strings and headers provide useful analytical leads. They do not tell us whether a file was executed, whether a particular string was used at runtime, or whether the file is malicious. For those conclusions we need additional evidence: relevant event logs, endpoint telemetry, cache records, Prefetch where applicable, and further static analysis. Never execute an unknown binary merely to identify it.

## 7. What should we document?

When documenting carved evidence, I would record the following:

- The source image identifier and verification hash.
- The tool, version, options, and output report.
- The byte offset, file size, detected format and recovered file hash.
- How the file structure and completeness were checked.
- Whether the original name, path, timestamps and user association came from separate evidence or remain unknown.

An important limitation is fragmentation. If a deleted file's original blocks are no longer contiguous or have been overwritten, a signature-based carver may return incomplete data or a false positive. SSD TRIM and encryption can also change what is recoverable.

If we receive a logical directory collection rather than a physical or filesystem-level image, creating a new image from those files does not recreate the original disk's unallocated space, slack space, filesystem layout or deleted content. It can be useful for searching the bytes we actually received, but the distinction should be explicit in our report.

## Conclusion

A deleted filename does not mean that its bytes no longer exist, and an unfamiliar filename does not tell us what the file really contains.

What matters is how we connect the recovered bytes to reliable evidence: the source offset, expected file structure, hashes, metadata and other forensic artifacts. Carving gives us a starting point. Validation is what gives that finding evidential value.

## References

- [Foremost project documentation](https://foremost.sourceforge.net/)
- [Kali Linux: Foremost usage](https://www.kali.org/tools/foremost/)
- [Microsoft: PE file format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Microsoft: CryptnetUrlCache troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/event-id-4107-or-id-11-is-logged)
- [SWGDE: Digital evidence collection best practices](https://www.swgde.org/documents/published-complete-listing/18-f-002-2-0/)
- [SWGDE: Confidence in forensic results and error mitigation](https://www.swgde.org/documents/published-complete-listing/12-q-001-swgde-establishing-confidence-in-digital-and-multimedia-evidence-forensic-results-by-error-mitigation-analysis/)
