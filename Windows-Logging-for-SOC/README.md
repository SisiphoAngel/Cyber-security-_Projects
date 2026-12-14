Welcome to my cybersecurity journey—specifically, my path toward becoming a **SOC Analyst**. This is my first solo project applying the foundational knowledge I gained from **Zaio Institute** to a real-world blue-team lab: the **Windows Logging for SOC** room on TryHackMe.

In this write-up, I walk through my investigation thought process, commands, Event Viewer filters, and key takeaways every step of the way.

---

**Task 1: Introduction & Navigating Windows Logs via Terminal**

The room opened with an important challenge regarding where Windows stores its event logs:

> *"Your first challenge may be to just open the logs, as they are stored in a binary format inside the `C:\Windows\System32\winevt\Logs` folder."*
> 

Normally, one might look for this folder using the Windows GUI, but my instructor's advice came straight to mind: *"Guys, you are now in cybersecurity—you have to learn how to use the terminal."* At first, I thought he was just trying to make life harder for us, but I now understand why the terminal is essential in a SOC: it acts like a shortcut or cheat code. At the end of the day, an analyst needs to find the threat actor in minutes, not days.

**Investigation Steps**

1. **Verified the log file location** in Command Prompt (`cmd`):
    
    **cmd**
    
    ```
    dir "C:\Windows\System32\winevt\Logs\System.evtx"
    ```
    
    Use code with caution.
    
2. **Checked my current user context** before copying the file:*Output:* `thm-pc\administrator`
    
    **cmd**
    
    ```
    whoami
    ```
    
    Use code with caution.
    
3. **Copied `System.evtx` to the Desktop** for easy analysis:
    
    **cmd**
    
    ```
    copy "C:\Windows\System32\winevt\Logs\System.evtx" C:\Users\Administrator\Desktop\
    ```
    
    Use code with caution.
    

---

**Task 2: Windows Event Logs & Event Viewer Basics**

Before diving into the incident investigation, I reviewed how Windows categorizes logs and how to read Event IDs inside Event Viewer.

**Baseline Log Question**

- **Question:** Looking at the last screenshot, which event ID describes a successful login? *(Format: LogSource / ID)*
- **Answer:** `Security / 4624`

---

**Task 3: Security Log: Authentication Analysis (`Practice-Security.evtx`)**

This is where the core investigation began using **Windows Event Viewer**.

**1. Detecting the Brute-Force Attack**

- **Question:** Open the "**Practice-Security.evtx**" file on the VM's Desktop. Which IP performed a brute force of the THM-PC?
- **Answer:** `10.10.53.248`
- **Investigation Notes:**
    - Filtered `Practice-Security.evtx` for **Event ID `4625`** (Failed Logon), which returned **14 events**.
    - Every failed attempt targeted the `Administrator` account with invalid credentials and originated from the same IP address (`10.10.53.248`), confirming a brute-force attack.

**2. Identifying the Compromised Account**

- **Question:** Which account was compromised by the attacker?
- **Answer:** `Administrator`
- **Investigation Notes:**
    - Filtered for **Event ID `4624`** (Successful Logon), returning **14 events**.
    - Reviewed the events and found that the brute-forcing IP (`10.10.53.248`) successfully authenticated into the **`Administrator`** account.
    - **Bonus Challenge (Custom XML Filtering):** Curious to see if the attacker also breached any other accounts, I switched to the **XML** tab in Event Viewer's filter menu and wrote a custom query to filter by both Event ID `4624` and the malicious IP simultaneously:
        
        **xml**
        
        ```
        <QueryList>
          <QueryId="0"Path="file://C:\Users\Administrator\Desktop\Practice-Security.evtx">
            <SelectPath="file://C:\Users\Administrator\Desktop\Practice-Security.evtx">
              *[System[(EventID=4624)]]
              and
              *[EventData[Data[@Name='IpAddress']='10.10.53.248']]
            </Select>
          </Query>
        </QueryList>
        ```
        
        Use code with caution.
        
    - This returned **3 events**, confirming that all successful logins from that IP were strictly to the `Administrator` account.

**3. Tracking the Malicious RDP Session**

- **Question:** What was the Logon ID of the malicious RDP login?
- **Answer:** `0x183C36D`
- **Investigation Notes:**
    - Inspected the successful logon events for **Logon Type `10`** (RemoteInteractive / RDP) to isolate remote desktop sessions.
    - Identified the specific Windows logon session ID (`0x183C36D`) tied to the attacker's RDP access.
- **Key Takeaway:** `Logon Type 10` identifies an RDP login, while the `Logon ID` tracks everything the attacker does during that specific Windows session.

---

**Task 4: Security Log: User Management & Persistence (`Practice-Security.evtx`)**

**1. Detecting Backdoor Account Creation**

- **Question:** Continue with the "**Practice-Security.evtx**" file on the VM's Desktop. Which user was created by the attacker soon after the RDP login?
- **Answer:** `svc_sysrestore`
- **Investigation Notes:**
    - Filtered `Practice-Security.evtx` for **Event ID `4720`** (A user account was created) occurring shortly after the malicious RDP login (`0x183C36D`), uncovering the rogue account `svc_sysrestore`.

**2. Privilege Escalation via Group Membership**

- **Question:** Which two privileged groups was the backdoor user added to?
- **Answer:** `Backup Operators` and `Remote Desktop Users`
- **Investigation Notes:**
    - Filtered the Security logs for **Event ID `4732`** (A member was added to a security-enabled local group), which returned **3 events**.
    - Inspected the events to confirm `svc_sysrestore` was added to **Backup Operators** and **Remote Desktop Users**.
- **Key Takeaway:** Event ID `4732` is critical for detecting privilege escalation and persistence when attackers add rogue accounts to high-privilege local groups.

---

**Task 5: Sysmon Log: Initial Access & Execution (`Practice-Sysmon.evtx`)**

**1. Identifying the Web Browser**

- **Question:** Which web browser did Sarah use to search?
- **Answer:** `Google Chrome`
- **Investigation Notes:**
    - Filtered `Practice-Sysmon.evtx` for **Event ID `1`** (Process Creation).
    - Checked the earliest relevant log at timestamp **`16:02:28`** under Sarah's user context (`sarah.miller`), confirming the execution of **`Google Chrome`** (`chrome.exe`).

**2. Identifying the Downloaded File**

- **Question:** Which file did Sarah download?
- **Answer:** `ckjg.exe`
- **Investigation Notes:**
    - Filtered the Sysmon log for **Event ID `11`** (FileCreate).
    - Located the newly written file in Sarah's Downloads folder via the **`TargetFilename`** field: `C:\Users\sarah.miller\Downloads\ckjg.exe`.

**3. Identifying the Source URL**

- **Question:** Which URL was used to download the file?
- **Answer:** `http://gettsveriff.com/bgj3/ckjg.exe`
- **Investigation Notes:**
    - Filtered the Sysmon log for **Event ID `15`** (FileCreateStreamHash), which captures the `Zone.Identifier` Alternate Data Stream ("Mark of the Web").
    - Checked the **`Contents`** field for `ckjg.exe:Zone.Identifier`, revealing the download source **`http://gettsveriff.com/bgj3/ckjg.exe`**.

---

**Task 6: PowerShell History Analysis (`ConsoleHost_history.txt`)**

**1. Identifying the First PowerShell Command**

- **Question:** What was the first PowerShell command run by the Administrator?
- **Answer:** `Get-ComputerInfo`
- **Investigation Notes:**
    - Inspected the Administrator's PSReadLine history file via Command Prompt:
        
        **cmd**
        
        ```
        type C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
        ```
        
        Use code with caution.
        
    - Identified **`Get-ComputerInfo`** as the very first entry at the top of the file.

**2. Finding When the First Command Was Run**

- **Question:** When did the Administrator run the first PS command? *(Format: April 18, 2025)*
- **Answer:** `May 18, 2025`
- **Investigation Notes:**
    - Checked the creation timestamp (`/tc`) of `ConsoleHost_history.txt`, which Windows generates upon a user's first PowerShell execution:
        
        **cmd**
        
        ```
        dir /tc C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
        ```
        
        Use code with caution.
        
    - Found the creation date **`05/18/2025`** (`May 18, 2025`).

**3. Locating the Flag in Local User History**

- **Question:** Can you find the flag stored in the PowerShell history? *(Format: THM{...})*
- **Answer:** `THM{it_was_me!}`
- **Investigation Notes:**
    - Enumerated local user profiles with `dir C:\Users`, identifying `Administrator`, `thm.alex`, and `thm.bob`.
    - Checked `thm.bob`'s PowerShell history:
        
        **cmd**
        
        ```
        type C:\Users\thm.bob\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
        ```
        
        Use code with caution.
        
    - Found the command `echo "THM{it_was_me!}" > flag.txt`, revealing the flag **`THM{it_was_me!}`**.

---

**Task 7: Sysmon Log: Persistence & C2 Communication (`Practice-Sysmon.evtx`)**

**1. Identifying Malware Persistence**

- **Question:** Continue with the "**Practice-Sysmon.evtx**" file on the VM's Desktop. Which file was created by the downloaded malware to persist on the host?
- **Answer:** `C:\Users\sarah.miller\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\DeleteApp.url`
- **Investigation Notes:**
    - Filtered `Practice-Sysmon.evtx` for **Event ID `11`** (FileCreate).
    - Located the event at `16:08:46` where the malware (`Image: C:\Users\sarah.miller\Downloads\ckjg.exe`, `ProcessId: 1460`) created a shortcut file inside the user's Startup folder (`TargetFilename`) to establish persistence (MITRE ATT&CK `T1023`).

**2. Identifying the Command & Control (C2) Server**

- **Question:** What is the Command & Control server malware connected to? *(Format: IP:Port)*
- **Answer:** `193.46.217.4:7777`
- **Investigation Notes:**
    - Filtered `Practice-Sysmon.evtx` for **Event ID `3`** (NetworkConnect).
    - Located the outbound TCP connection initiated by `ckjg.exe` (`ProcessId: 1460`) at `16:08:58` connecting to **`DestinationIp: 193.46.217.4`** on **`DestinationPort: 7777`**.

**3. Identifying Suspicious DNS Activity**

- **Question:** Which domain did the malware successfully resolve / connect to?
- **Answer:** `hkfasfsafg.click`
