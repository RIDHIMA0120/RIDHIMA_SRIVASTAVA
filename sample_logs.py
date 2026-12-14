"""
Sample operating-system logs for System Log Anomaly Analysis.
Contains illustrative Windows Event Viewer (CSV) and Linux (syslog/auth.log)
entries mixing normal baseline activity with anomalies for defensive review.
"""

WINDOWS_SAMPLE_CSV = """Date and Time,Event ID,Source,Level,Task Category,Message
2026-12-14 08:45:10,7036,Service Control Manager,Information,None,The Windows Update service entered the running state.
2026-12-14 08:52:03,4624,Microsoft-Windows-Security-Auditing,Information,Logon,An account was successfully logged on. Account Name: student_lab Logon Type: 2
2026-12-14 09:08:14,4625,Microsoft-Windows-Security-Auditing,Audit Failure,Logon,An account failed to log on. Account Name: admin_test Failure Reason: Unknown user name or bad password. Source IP: 192.168.1.45
2026-12-14 09:08:29,4625,Microsoft-Windows-Security-Auditing,Audit Failure,Logon,An account failed to log on. Account Name: admin_test Failure Reason: Unknown user name or bad password. Source IP: 192.168.1.45
2026-12-14 09:08:44,4625,Microsoft-Windows-Security-Auditing,Audit Failure,Logon,An account failed to log on. Account Name: admin_test Failure Reason: Unknown user name or bad password. Source IP: 192.168.1.45
2026-12-14 09:09:02,4625,Microsoft-Windows-Security-Auditing,Audit Failure,Logon,An account failed to log on. Account Name: admin_test Failure Reason: Unknown user name or bad password. Source IP: 192.168.1.45
2026-12-14 09:15:40,10016,DistributedCOM,Warning,None,The application-specific permission settings do not grant Local Activation permission for the COM Server application.
2026-12-14 09:42:11,4624,Microsoft-Windows-Security-Auditing,Information,Logon,An account was successfully logged on. Account Name: student_lab Logon Type: 2
2026-12-14 10:24:55,7031,Service Control Manager,Error,None,The Print Spooler service terminated unexpectedly. It has done this 1 time(s).
2026-12-14 10:25:12,7034,Service Control Manager,Error,None,The Print Spooler service terminated unexpectedly. Corrective action will not be taken.
2026-12-14 10:40:00,1001,Windows Error Reporting,Information,None,Fault bucket 1492837412, type 0 Event Name: APPCRASH
2026-12-14 11:12:05,51,Disk,Warning,None,An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.
2026-12-14 11:12:18,51,Disk,Warning,None,An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.
2026-12-14 11:12:31,51,Disk,Warning,None,An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.
2026-12-14 11:39:48,6008,EventLog,Error,None,The previous system shutdown at 11:38:10 AM on 12/14/2026 was unexpected.
2026-12-14 11:40:02,41,Microsoft-Windows-Kernel-Power,Critical,None,The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly.
2026-12-14 11:41:20,6005,EventLog,Information,None,The Event log service was started.
2026-12-14 02:18:44,4624,Microsoft-Windows-Security-Auditing,Information,Logon,An account was successfully logged on during off-hours. Account Name: backup_svc Logon Type: 3 Source IP: 10.0.0.12
"""

LINUX_SAMPLE_LOG = """2026-12-14T08:30:05+05:30 lab-ubuntu systemd[1]: Started Daily apt download activities.
2026-12-14T08:45:12+05:30 lab-ubuntu sshd[1420]: Accepted publickey for student from 192.168.1.20 port 51234 ssh2
2026-12-14T09:10:03+05:30 lab-ubuntu sshd[1588]: Failed password for invalid user admin from 192.168.1.77 port 44120 ssh2
2026-12-14T09:10:15+05:30 lab-ubuntu sshd[1590]: Failed password for invalid user admin from 192.168.1.77 port 44122 ssh2
2026-12-14T09:10:28+05:30 lab-ubuntu sshd[1592]: Failed password for invalid user root from 192.168.1.77 port 44125 ssh2
2026-12-14T09:10:41+05:30 lab-ubuntu sshd[1595]: Failed password for invalid user root from 192.168.1.77 port 44129 ssh2
2026-12-14T09:11:02+05:30 lab-ubuntu sshd[1595]: message repeated 3 times: [ Failed password for root from 192.168.1.77 ]
2026-12-14T09:35:00+05:30 lab-ubuntu CRON[1640]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)
2026-12-14T10:25:14+05:30 lab-ubuntu systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE
2026-12-14T10:25:14+05:30 lab-ubuntu systemd[1]: nginx.service: Failed with result 'exit-code'.
2026-12-14T11:05:10+05:30 lab-ubuntu kernel: [ 4120.112041] EXT4-fs warning (device sda1): ext4_end_bio:343: I/O error 10 writing to inode 144201
2026-12-14T11:05:22+05:30 lab-ubuntu kernel: [ 4132.441022] EXT4-fs warning (device sda1): ext4_end_bio:343: I/O error 10 writing to inode 144201
2026-12-14T11:05:35+05:30 lab-ubuntu kernel: [ 4145.901200] EXT4-fs warning (device sda1): ext4_end_bio:343: I/O error 10 writing to inode 144201
2026-12-14T11:39:50+05:30 lab-ubuntu systemd-logind[812]: System is rebooting.
2026-12-14T11:40:18+05:30 lab-ubuntu kernel: [    0.000000] Linux version 6.8.0-45-generic (buildd@lcy02-amd64-044)
2026-12-14T02:14:09+05:30 lab-ubuntu sudo[2104]:  student : TTY=pts/1 ; PWD=/home/student ; USER=root ; COMMAND=/bin/cat /etc/shadow
"""
