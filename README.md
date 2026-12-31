# Duoray Project

Duoray Project brings together the source code for Duolytics, CAPTCHA, verification, geographic access controls and VPN account management.

| Component | Source |
| --- | --- |
| Analytics, dashboard, event collector and CAPTCHA | [PHP application](duolytics/duolytics-app.php) · [Scheduled cleanup](duolytics/duolytics-cleanup.php) |
| Account settings and service APIs | [Service module](duolytics/duolytics-services.php) |
| Verification sessions and camera checks | [Verification engine](duolytics/duo_verify_engine/) |
| Geographic access rules and site integration | [Blocker engine](duolytics/duo_blocker_engine/) |
| VPN account synchronization and deployment | [Sync client](duolytics/vpn/sync.py) · [VMmanager scripts](duolytics/vpn/vmmanager/) |
| Web entry points | [Seven document roots](duolytics/public_html/) |

[Installation and configuration in Russian](duolytics/README.md) · [Kimishimi For GIT](license.md)
