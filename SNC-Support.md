# SNC Support

SAPMAP can leverage SNC for RFC connections. In order to do that, you need a key pair in form of a PSE file and the SAPCRYPTOLIB package from me.sap.com. When SNC for server-to-server RFC connections is configured on the target, you need a key pair that is trusted by the target. The safest way to get one is to steal `SAPSNCS.pse` from a pwned application server. Currently, only Linux is supported.

> **"Linux" means the host running SAPMAP — not the target.** The one-OS constraint is about the machine SAPMAP runs on (where the SAPCRYPTOLIB and `SECUDIR` live); it says nothing about the target SAP system. SNC is negotiated on the wire, so SAPMAP speaks SNC to a target on **AIX, Windows, HP-UX, Linux, …** exactly the same way — there are no target-OS-specific steps. You only need SAPMAP itself to run on Linux.

> **Scope: SNC applies to the RFC path only.** The plaintext-DIAG features (client enumeration, the DIAG login-screen scan) are **not** SNC-wrapped. On a target that enforces SNC for GUI logon (`snc/only_encrypted_gui=1`) those stay blocked regardless of your SNC config — that is the server correctly refusing cleartext, not a SAPMAP limitation. To read the client list on such a target, use the SNC-RFC path instead (e.g. `RFC_READ_TABLE` on `T000`).

## Installation

1. Create a directory on the box that runs sapmap. Unpack the SAPCRYPTOLIB.SAR into that directory. Globally set the `SECUDIR` environment variable to that directory.
2. Copy your PSE file into `$SECUDIR`. In case you stole a `cred_v2`, use pysap (https://github.com/OWASP/pysap/blob/master/pysap/SAPCredv2.py) to extract the PIN. Then change the PIN to the empty PIN. (`sapgenpse seclogin -r`).
3. In SAPMAP, choose the menu item *Actions* ──► *SNC Configuration*. Please note that SAPMAP must also access the environment variable `SECUDIR`.
4. If the dialog that opens says "SNC Configuration not ok" you need to check steps 1 and 2. In that case, the OS process running SAPMAP cannot see `SECUDIR` and thus not access the shared object and the PSE. Otherwise continue to 5.
5. Click on "Test SNC Configuration". SAPMAP will start a subprocess running `sapgenpse seclogin`. It will determine the SNC name used by SAPMAP which appears in the text field "SNC Identity".

## SNC communication to targets

Now SAPMAP is capable of speaking RFC over SNC. SAPMAP chooses to speak SNC to a target as soon as you maintain the "SNC name" on the target. That can be done throught the context menu on server nodes. Whenever SAPMAP tries to establish an SNC connection to a target, it will automatically determine the target port for RFC based on the SNC configuration. This means: Is SAPMAP correctly SNC configured and target has an SNC name? RFC port is 4800 + sysnr. Is one of the two conditions not met? RFC port is 3300 + sysnr.

The SNC name can also be set without typing it: a SAP UI landscape XML import picks up the `sncname` attribute on each `<Service>` entry and stores it on the node automatically (issue #163). Re-importing over an already-known system fills in a missing SNC name without overwriting anything else.

The same SNC gate applies to the password-spray **RFC fallback** (issue #106) that validates SYSTEM / COMMUNICATION / SERVICE users (`USTYP B/S/C`) which DIAG cannot confirm: when a target carries an SNC name and the global SNC posture is configured, the name is threaded through the spray engine into the credential check, so those service-user candidates can be validated against SNC-only targets as well (issue #168).

## Constraints

* Valid targets are only ABAP application servers.
* Only supported in combination with `libsapnwrfc`.
* No coexistance of SNC and non-SNC for an individual system. Either SNC exclusive or plain RFC.
* SNC covers the **RFC** path only — not the plaintext-DIAG features (client enumeration, DIAG login-screen scan). See the scope note at the top.
* Only Linux OS is currently supported **for the host running SAPMAP**. The target server's OS (AIX, Windows, …) is irrelevant — SNC is negotiated on the wire.
* When establishing the connection, the flag `snc_sso=0` is set. This means that SNC only cryptographically secures the transport layer. Client authentication is left to application layer. I.e. you still need to have valid credentialy to connect to the target.
