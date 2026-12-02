---
id: wordpress-web-shell-sof-elk
title: "Investigating a WordPress Web Shell Through Access Logs with SOF-ELK"
date: 2026-12-02
tag: Web Server Forensics
labPlatform: Blue Team Labs Online
tags: ["SOF-ELK", "WordPress", "Apache Access Logs", "Web Shell"]
readTime: 13
views: 0
private: false
excerpt: "Follow a failed filename lookup through Apache access logs to trace a WordPress web shell across two clients in SOF-ELK."
related:
  - iconcache-db-shared-folders-usb-evidence
  - cyberchef-aes-powershell-unpacking
---

**Tags**  SOF-ELK · WordPress · Apache Access Logs · Web Shells · Incident Response

## Summary

In this Blue Team Labs Online walkthrough, we’ll open an Apache `access.log` in SOF-ELK and investigate a burst of requests to a WordPress site. We’ll follow a filename from a failed lookup to a different uploads directory, where a second client helps us connect the requests to a PHP web shell. Along the way, we’ll see what the server recorded and where we’d need evidence from the host to go further. All times are UTC.

## What kind of site are we looking at?

Let’s place `access.log` in `/logstash/httpd` on the SOF-ELK VM and open the `httpdlog-*` data view in Discover. If our events aren’t visible yet, we can widen the time range. Once they appear, let’s sort them oldest first. For this first pass, we’ll display the timestamp, request method, requested URL, referrer, response status, source IP and user agent. What can we learn from a few rows before we apply a filter? Paths such as `/wp-admin/customize.php` and `/wp-cron.php` give us our first clue that we’re looking at WordPress traffic.

![Setting up the HTTP log view in SOF-ELK.](/assets/img/wordpress-web-shell-sof-elk/01.webp)

*Setting up the HTTP log view in SOF-ELK.*

## Several POSTs share a login-page referrer

Now that we recognise the WordPress paths, one way into this log is for us to look at submissions. Do any clients keep coming back to the same page? Let’s add filters for `http.request.method: POST` and `http.response.status_code: 200`, keeping every source IP visible. The screenshot shows 121 matching events. The first two visible rows have different referrers and clients. A few rows down, the same values repeat.

![As we read across the highlighted rows, let’s compare the timestamps, referrer, source IP and user agent.](/assets/img/wordpress-web-shell-sof-elk/02.webp)

*As we read across the highlighted rows, let’s compare the timestamps, referrer, source IP and user agent.*

Let us start with the timestamps. On 14 January, four POSTs arrive between 05:51:37 and 05:51:39. All four show the same login-page referrer (③), the same source, `197.23.128.35` (②), and a user-agent string claiming Android 2.2 (①). A fifth matching POST follows at 05:52:34. That repetition gives us a reason to expand a row. When we expand the row, let’s check the requested URL separately. The highlighted `http.request.referrer` field tells us which page the client reported coming from. A 200 alone cannot tell us whether anyone signed in. Let’s keep that referrer in view and see who else used it.

## How did the second client find that login page?

Let’s read a little further down the table. At 05:54:14, the same login-page referrer appears with a different IP, `119.241.22.121`, and a Firefox user agent. How did this client reach that page? To find out, let’s filter on the new IP, clear the POST and status filters, and scroll back through its earlier requests. At 05:42:34 it requests the home page, followed by assets for Contact Form 7 and Simple File List. Around 05:48–05:50 it starts trying several login and admin paths. In that group of requests, a GET for `/adminlogin` returns 302. A redirect tells us to look at where the client went next. From 05:54 onward, we see repeated POSTs to `/wp-login.php?itsec-hb-token=adminlogin`. Some receive 200, then we see 403s alongside requests for lockout-related resources.

![Requests associated with the second source seen at the custom login page.](/assets/img/wordpress-web-shell-sof-elk/03.webp)

*Requests associated with the second source seen at the custom login page.*

We can recover the login URI from those requests. Proving an admin login takes another piece of evidence, such as an authenticated session accessing a restricted page. A login form can return 200 when it displays a password error. The repeated submissions and lockout evidence support attempted password guessing. We’ve traced how this client reached the login page. Let’s keep following its traffic past the 403s. Does it keep using the Firefox user agent we saw earlier?

## What else did the login client send?

A later request from the same IP carries a different user agent. Let’s clear the IP filter and group the user agents so we can see which tools appeared and which clients used them. In the Visualize Library, we’ll create a table from `httpdlog`. If we group the rows by `user_agent.original.keyword` and raise the row limit to 500, two entries stand out. Let’s follow each one back to its request.

![Grouping the original user-agent strings exposes the scanner names in the lab traffic.](/assets/img/wordpress-web-shell-sof-elk/04.webp)

*Grouping the original user-agent strings exposes the scanner names in the lab traffic.*

At 06:01:41, the user-agent field shows `WPScan v3.8.10` from `119.241.22.121`. At 06:12:53, the user-agent field shows `sqlmap/1.4.11#stable` from `168.22.54.119`. The first client had been requesting WordPress resources. The second went on to send injection probes. The user-agent strings identify what the clients claimed to be, and the request patterns fit those claims. We still need an observable result before concluding a probe worked.

![At 06:12:53 UTC, the sqlmap POST from 168.22.54.119 received a 302. We’ll need the next request to see where the client went.](/assets/img/wordpress-web-shell-sof-elk/05.webp)

*At 06:12:53 UTC, the sqlmap POST from 168.22.54.119 received a 302. We’ll need the next request to see where the client went.*

![At 06:01:41 UTC, the WPScan request from 119.241.22.121 received a 403. This row shows which scanner request the server refused.](/assets/img/wordpress-web-shell-sof-elk/06.webp)

*At 06:01:41 UTC, the WPScan request from 119.241.22.121 received a 403. This row shows which scanner request the server refused.*

## After the form submissions, which files did the client look for?

We’ve seen the login attempts and scanner requests. Let’s go back to the plugin traffic in Discover and look for the contact page. The SOF-ELK capture below is already filtered to `103.69.55.212`. At 06:20:34 UTC, the referrer is `/contact-us/`. Three seconds later, two GET rows show the Contact Form 7 stylesheet ending in `styles.css?ver=5.3.1` in that same referrer column. At 06:20:38 we see a POST with `/contact-us/` as its referrer, followed by GETs returning 404. Which URLs did the client actually request? Let’s keep the source IP selected and add `url.path` so we can read the request targets.

![At 06:20:37 UTC, two GET events from 103.69.55.212 show the same Contact Form 7 stylesheet referrer ending in styles.css?ver=5.3.1.](/assets/img/wordpress-web-shell-sof-elk/07.webp)

*At 06:20:37 UTC, two GET events from 103.69.55.212 show the same Contact Form 7 stylesheet referrer ending in styles.css?ver=5.3.1.*

That makes the plugin worth checking. Its developer documented a file-upload vulnerability in that release and fixed it in 5.3.2. [Contact Form 7 release advisory](https://contactform7.com/2020/12/17/contact-form-7-532/)

![The stylesheet referrer gives us a version to check. Contact Form 7 5.3.1 falls within the affected range for CVE-2020-35489. Let’s return to Discover and see which files the client tried to retrieve after submitting the form.](/assets/img/wordpress-web-shell-sof-elk/08.webp)

*The stylesheet referrer gives us a version to check. Contact Form 7 5.3.1 falls within the affected range for CVE-2020-35489. Let’s return to Discover and see which files the client tried to retrieve after submitting the form.*

Between 06:20:04 and 06:20:38, this client sends five POSTs to `/wp-json/contact-form-7/v1/contact-forms/7/feedback`. Discover shows that each request returned HTTP 200 with an 863-byte response. What did WordPress do with the form submission? The server-side PHP notice shows that Contact Form 7 tried to email the submitted message to `admin@127.0.0.1`. The email’s `attachments` field was empty. WordPress reported `wp_mail_failed`, and the server reported that `/usr/sbin/sendmail` was missing. That explains the email delivery failure. To see whether a file was reachable on the website, let’s go back to Discover and look at the client’s next GET requests.

![The feedback requests provide a time window for comparing web and application events.](/assets/img/wordpress-web-shell-sof-elk/09.webp)

*The feedback requests provide a time window for comparing web and application events.*

Let’s look at the three GETs that returned 404 just after 06:21. The client requests the Contact Form 7 uploads directory, then `fr34k.png` and `test.png` beneath it. All three GETs return 404. At 06:21:08, let’s expand the GET whose requested path ends in fr34k.png. Even though the file wasn’t reachable there, the request tells us this client already had a specific name in mind. We can search for that name elsewhere.

![When we put url.path beside the status, we can see which files the client tried to reach. The Contact Form 7 paths ending in fr34k.png and test.png both returned 404.](/assets/img/wordpress-web-shell-sof-elk/10.webp)

*When we put url.path beside the status, we can see which files the client tried to reach. The Contact Form 7 paths ending in fr34k.png and test.png both returned 404.*

Let’s read two more requests from this IP before we widen the search. At 06:22:01 the client requests the Simple File List plugin directory. At 06:22:03 it requests the plugin’s `readme.txt`. Both return 200. Now we have a question we can test: does the filename we just saw under Contact Form 7 turn up under this other plugin? Let’s clear the IP and directory filters and search the requested path for `fr34k`. Using just the basename lets us find it even if the extension changes.

## Where else did fr34k turn up?

![At 06:21:08, 103.69.55.212 received a 404 for fr34k.png under Contact Form 7. At 06:26:53, 119.241.22.121 received a 200 for the same basename under Simple File List. Clearing the IP filter reveals both events, 5 minutes 45 seconds apart.](/assets/img/wordpress-web-shell-sof-elk/11.webp)

*At 06:21:08, 103.69.55.212 received a 404 for fr34k.png under Contact Form 7. At 06:26:53, 119.241.22.121 received a 200 for the same basename under Simple File List. Clearing the IP filter reveals both events, 5 minutes 45 seconds apart.*

The search brings up another GET for the same filename at 06:26:53. This time `fr34k.png` returns 200 under Simple File List, and the source has changed to `119.241.22.121`. How did the file get there? In Discover, let’s open the surrounding documents for that hit. A filename search can hide the requests on either side because their URLs name plugin handlers. Three events share that timestamp. Let’s use the method and requested path to tell them apart, then follow the next GET at 06:27:04.

| Time (UTC) | What we see | Why we follow it |
| --- | --- | --- |
| 06:26:53 | 119.241.22.121 sends a POST to the Simple File List upload handler. The server returns 200 and 236 bytes. | This gives us a candidate upload. To see whether a file became reachable, we check the next GET. |
| 06:26:53 | The same IP retrieves /wp-content/uploads/simple-file-list/fr34k.png. The response is 200 and 84,690 bytes. | This is our search hit. We now have a directory and a successful retrieval to compare with what follows. |
| 06:26:53 | The same IP sends a POST to the plugin’s file-management handler. The server returns 200 and 236 bytes. The referrer identifies the Simple File List management page. | The log omits the POST body. To work out what likely changed, we look for the next request under that directory. |
| 06:27:04 | 103.69.55.212 retrieves /wp-content/uploads/simple-file-list/fr34k.php and receives 200. | The directory and basename match the earlier GET for fr34k.png. The extension and the client have changed. This gives us the precise PHP path to investigate. |

![Pivoting on fr34k brings the Simple File List activity into the same investigation.](/assets/img/wordpress-web-shell-sof-elk/12.webp)

*Pivoting on fr34k brings the Simple File List activity into the same investigation.*

![The Python client and Simple File List referrer give us another way to locate the surrounding file-management requests.](/assets/img/wordpress-web-shell-sof-elk/13.webp)

*The Python client and Simple File List referrer give us another way to locate the surrounding file-management requests.*

The 84,690 bytes belong to the response for the PNG-named resource. Its extension alone tells us nothing about the bytes inside. What gives the event weight is the next successful retrieval. The directory and unusual basename stay the same, the extension changes to PHP, and the file-management request falls between them. Together, those observations strongly support a rename within Simple File List.

![Wordfence published this CVE-2020-36847 record on 12 July 2025. Its description of a rename flaw in Simple File List through 4.2.2 fits the filename change in the 2021 traffic. The installed version remains unconfirmed.](/assets/img/wordpress-web-shell-sof-elk/14.webp)

*Wordfence published this CVE-2020-36847 record on 12 July 2025. Its description of a rename flaw in Simple File List through 4.2.2 fits the filename change in the 2021 traffic. The installed version remains unconfirmed.*

Let’s look at the source IP on the 06:27:04 GET for fr34k.php. Where have we seen it before? It’s the client that asked for `fr34k.png` at 06:21:08 and got a 404 under Contact Form 7. Now it has reached the PHP path eleven seconds after the other client’s file-management POST. That connects the two clients’ activity. One successful GET still leaves us with a question: what did this client actually do with the PHP file?

## What did the client do with fr34k.php?

To see how often the client came back, let’s filter on the full path `/wp-content/uploads/simple-file-list/fr34k.php` across all source IPs. We’ll keep every response status visible so we can see when the server’s reply changes. Between 06:27:04 and 06:30:01, we get **seven GETs and nine POSTs with HTTP 200**. The POST responses vary in size, including 1,213, 5,436 and 6,513 bytes.

Repeated POSTs to the newly reachable PHP file, interleaved with GETs and differently sized replies, are the strongest evidence of interactive web shell use. The missing piece is the POST body. Response lengths let us distinguish exchanges, but they can’t tell us what someone typed. To identify an operating system command, I’d look for a process created by the web server or PHP worker during that three-minute window.

## When did the shell stop responding?

| UTC | Method | Status | What we learn |
| --- | --- | --- | --- |
| 06:30:01 | POST | 200 | Last successful request, with a 215-byte response. |
| 06:30:05 | GET | 404 | Four seconds later, the server reported the same path missing. |

![Last successful shell request. The POST at 06:30:01 UTC returned 200 with a 215-byte response.](/assets/img/wordpress-web-shell-sof-elk/15.webp)

*Last successful shell request. The POST at 06:30:01 UTC returned 200 with a 215-byte response.*

![Let’s expand the surrounding documents and read the next row. Four seconds later, the same client requested the shell again and received 404.](/assets/img/wordpress-web-shell-sof-elk/16.webp)

*Let’s expand the surrounding documents and read the next row. Four seconds later, the same client requested the shell again and received 404.*

Deletion is a plausible explanation. To establish who removed the file, or whether the final POST triggered it, we’d need filesystem or process evidence. The precise finding we can take from these two rows is that the shell path stopped resolving between the requests.

## Was the shell the only path that disappeared?

So far we’ve been filtering on one PHP path. To see whether the rest of WordPress was still responding, let’s clear that path filter, widen the time window and compare resources that returned 200 earlier. Around 07:41, previously reachable WordPress resources began returning 404. Apache also reported that it could no longer locate `wp-login.php` and `wp-cron.php`. The site root still returned 200, and an internal browser retrieved `/YouShouldSeeThis.txt` at 07:46:52. Its contents are unknown. The site had changed, but we can’t attribute those changes to a particular shell command from this record.

## Investigation timeline

We found the shell by following a filename across two clients. Now let’s put their requests back in time order so we can see when their activity crossed paths.

| Time (UTC) | What the server recorded |
| --- | --- |
| 05:42:34–05:54:14 | 119.241.22.121 browses WordPress and probes login paths. At 05:51:37, 197.23.128.35 begins a burst of POSTs with the login-page referrer. At 05:54:14, we see that referrer from 119.241.22.121. Successful admin access remains unconfirmed. |
| 06:01:41 and 06:12:53 | A WPScan request from 119.241.22.121 receives 403. Later, a sqlmap POST from 168.22.54.119 receives 302. |
| 06:20:04–06:20:38 | 103.69.55.212 submits five POSTs to the Contact Form 7 feedback endpoint. Each receives 200. |
| 06:21:08–06:22:03 | That client looks for fr34k.png under Contact Form 7 and gets 404. It then requests the Simple File List directory and readme. |
| 06:26:53 | 119.241.22.121 retrieves fr34k.png from the Simple File List uploads directory. A file-management POST follows in the same second. |
| 06:27:04–06:30:01 | Eleven seconds later, 103.69.55.212 retrieves fr34k.php in that directory. Across this interval the PHP path returns 200 for seven GETs and nine POSTs, consistent with interactive shell use. |
| 06:30:05 | Four seconds after the last successful POST, the same client gets 404 for the shell path. The log leaves the cause open. |
| Around 07:41–07:46:52 | Other WordPress resources begin returning 404. At 07:46:52 an internal browser retrieves /YouShouldSeeThis.txt. The available records leave the cause of these later changes unresolved. |

The strongest link is easy to miss when we follow one IP at a time. The client that first looked for **fr34k** under Contact Form 7 is the client that later used the PHP file. Between those two events, a second client interacted with the same basename under Simple File List. That combination of filename, directory, timing and source changes is why we assess the activity as coordinated. The logs leave open who controlled the two addresses.

**Try the hunt on another host.** Let’s look in the uploads directory for a basename requested first with an image extension and later with a PHP extension. We’ll keep all source addresses visible so we can compare the directory, timestamps and responses before deciding whether the pair deserves investigation.
