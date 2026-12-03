AEGIS ICS  —  PORTABLE RED-TEAM DRILL  (USB stick)
==================================================

WHAT THIS IS
    A self-contained attack harness. Copy this whole "redteam" folder onto a USB
    stick. On the computer that is running the Aegis ICS software, run the drill.
    It launches a staged sequence of real cyber-attacks against the software and
    prints, for each one, whether the software defended and what the attack would
    have cost.

HOW TO RUN IT
    Windows : double-click  run_drill.bat
    Any OS  : open a terminal in this folder and run:  python3 aegis_redteam.py

    That is all. Nothing to install (only standard Python is used), nothing to
    configure. The drill finds the running software by itself.

WHAT HAPPENS
    PERIMETER STAGES (no credentials - these should bounce off):
        1. Unauthenticated telemetry flood
        2. Forged-token telemetry injection
        3. Control command with no session / CSRF token
        4. Operator credential brute force
    PHYSICAL-PROCESS STAGES (a compromised field device feeding bad data):
        5. Replay / stale-frame attack
        6. Signature tampering / spoofing
        7. False data injection (out-of-envelope spike)
        8. Coordinated multi-variable (Stuxnet-style)

    After the perimeter stages are rejected, the physical stages drive the
    software's real detection: it quarantines the affected node, and the
    financial engine reports the downtime cost it incurred and the catastrophe
    it prevented. Open the software's Financial tab or NIST report afterwards to
    see the full incident write-up and audit trail.

    When the drill finishes it restores the plant (rejoins any node it isolated).
    Pass --no-reset to leave the quarantine in place.

SAFETY
    The drill only ever talks to 127.0.0.1 (this machine). The physical stages
    are authorised by a one-time token the software writes to its own data
    directory, so only a program running on the same computer can trigger them.

OPTIONS
    python3 aegis_redteam.py --url http://127.0.0.1:5000   (point at a specific instance)
    python3 aegis_redteam.py --token <token>               (supply the token manually)
    python3 aegis_redteam.py --no-reset                    (leave nodes isolated)
