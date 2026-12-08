// First-hour stopgap playbook. This command only PRINTS commands.
// tvgate never stops, starts, updates or removes anything itself: the
// operator reads the playbook and runs the commands by hand.
//
// Sources: bulletin TV-2026-1017 section 4 (stop the applications and
// services until the update is applied) and the vendor download pages
// linked from the bulletin. Checked 2026-12-08.

import type { Platform } from "./types.js";

export interface PlaybookStep {
  title: string;
  commands: string[];
  note: string;
}

export function playbookFor(os: Platform): PlaybookStep[] {
  if (os === "macos") {
    return [
      {
        title: "1. Stop TeamViewer (until patched)",
        commands: [
          "sudo launchctl unload /Library/LaunchDaemons/com.teamviewer.teamviewer_service.plist",
          "pkill -f TeamViewer",
        ],
        note: "If the daemon plist is not present, quitting the app from the menu bar is enough for a desktop-only install.",
      },
      {
        title: "2. Update to 15.84.7 (or the fixed build for your branch)",
        commands: [
          "Open TeamViewer, then Help > Check for new version, and install 15.84.7.",
          "Or download the fixed build from teamviewer.com and install it by hand.",
        ],
        note: "Legacy branches: 15.64.12 (Windows 7/8), 14.7.48883, 13.2.154024 (macOS).",
      },
      {
        title: "3. Verify",
        commands: ["tvgate scan", "tvgate check"],
        note: "check must print GATE PASS and exit 0 before you call the host done.",
      },
    ];
  }
  if (os === "windows") {
    return [
      {
        title: "1. Stop TeamViewer (until patched)",
        commands: [
          "net stop TeamViewer",
          "taskkill /F /IM TeamViewer.exe",
          "taskkill /F /IM TeamViewer_Service.exe",
        ],
        note: "Run in an elevated command prompt. QuickSupport needs no service stop: close the window and delete the file.",
      },
      {
        title: "2. Update to 15.84.7 (or the fixed build for your branch)",
        commands: [
          "winget upgrade TeamViewer.TeamViewer",
          "Or download the fixed build from teamviewer.com and install it by hand.",
        ],
        note: "Legacy branches: 15.64.12 (Windows 7/8), 14.7.48883, 13.2.36233 (Windows).",
      },
      {
        title: "3. Verify",
        commands: ["tvgate scan", "tvgate check"],
        note: "check must print GATE PASS and exit 0 before you call the host done.",
      },
    ];
  }
  return [
    {
      title: "1. Stop TeamViewer (until patched)",
      commands: [
        "sudo systemctl stop teamviewerd",
        "sudo systemctl disable teamviewerd",
        "pkill -f teamviewer",
      ],
      note: "The vendor's own advice when an immediate update is not possible: stop the applications and services until the update is applied.",
    },
    {
      title: "2. Update to 15.84.7 (or the fixed build for your branch)",
      commands: [
        "Download teamviewer_amd64.deb from teamviewer.com, then:",
        "sudo dpkg -i teamviewer_amd64.deb",
        "Or: sudo apt update && sudo apt install --only-upgrade teamviewer",
      ],
      note: "Legacy branches: 14.7.48883, 13.2.154025 (Linux). QuickSupport portable: delete the file, then download a fresh one.",
    },
    {
      title: "3. Verify",
      commands: ["tvgate scan", "tvgate check"],
      note: "check must print GATE PASS and exit 0 before you call the host done.",
    },
  ];
}

export const PLAYBOOK_HEADER =
  "First-hour stopgap for CVE-2026-125690 (bulletin TV-2026-1017). " +
  "These are commands for YOU to run; tvgate never runs them. " +
  "The server-side block (unpatched devices only accept partners they " +
  "have connected to before) is a speed bump, not a patch: patch anyway.";
