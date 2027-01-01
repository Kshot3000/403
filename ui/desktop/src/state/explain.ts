import type { AlertRecord, ContainmentLedgerRecord } from "../ipc/types";

export interface Explanation {
  what: string;
  advice: string;
}

/** One line for lists. Like the explanation, it says only what the rule checked. */
export function alertTitle({ rule_id, image_name, summary }: Pick<AlertRecord, "rule_id" | "image_name" | "summary">): string {
  const program = image_name ?? "A program";
  switch (rule_id) {
    case "ransomware_fast_path":
      return `${program} scrambled many files within seconds`;
    case "encoded_powershell_entropy":
      return "PowerShell was given a disguised command";
    case "office_browser_lolbin_spawn":
      return `An Office app or browser started ${program}`;
    case "unsigned_user_writable_path":
      return `${program} doesn't say who made it`;
    case "credential_access":
      return /vssadmin/i.test(summary) && !/lsass/i.test(summary)
        ? "A command to delete Windows' backups was used"
        : `${program} opened Windows' sign-in details`;
    case "password_dump_command":
      return "A command tried to copy your passwords";
    case "backup_deletion_command":
      return "A command tried to delete Windows' backups";
    case "download_and_run":
      return "A command tried to fetch code and run it";
    case "protection_turned_off":
      return "A command tried to weaken Windows' protection";
    case "harmful_file_model":
      return `${program} looks like a harmful program`;
    case "learned_rule":
      return `${program} matched an earlier attack`;
    case "tier1_risk_score":
      return `${program} did several unusual things`;
    default:
      return `${program} matched a safety rule`;
  }
}

/** Says what a rule saw in everyday words. Never claims more than the rule checked. */
export function explainAlert(alert: Pick<AlertRecord, "rule_id" | "summary">): Explanation {
  switch (alert.rule_id) {
    case "ransomware_fast_path":
      return {
        what: "This program replaced the contents of many existing files within a few seconds, and the new contents look scrambled. Ransomware does this when it locks your files. Encryption tools that you use on purpose look the same.",
        advice: "If you weren't encrypting files yourself, make sure the program is stopped, then check your recent files.",
      };
    case "encoded_powershell_entropy":
      return {
        what: "PowerShell, a Windows command tool, was started with a command disguised as scrambled text. Attackers do this to hide what they run. Some management tools do it too.",
        advice: "If you or your IT support weren't running a script, close the program that started it and run a virus scan.",
      };
    case "office_browser_lolbin_spawn":
      return {
        what: "An Office app or web browser started a Windows system tool that attackers often misuse. Harmful documents and downloads can do this.",
        advice: "If you just opened a document or download you don't trust, close it and delete it.",
      };
    case "unsigned_user_writable_path":
      return {
        what: "403 couldn't confirm who made this program, and it ran from a folder that any program can write to, such as Temp or AppData. Many small, harmless tools look like this, and so does a lot of malware.",
        advice: "If you don't recognize the program, don't run it again, and scan it.",
      };
    case "credential_access":
      return explainCredentialAccess(alert.summary);
    case "password_dump_command":
      return {
        what: "A command tried to copy the place where Windows keeps your passwords or sign-in details. Attackers do this to get into your accounts. Ordinary programs almost never do.",
        advice: "If you didn't do this yourself, disconnect from the internet, then change your passwords from another device.",
      };
    case "backup_deletion_command":
      return {
        what: "A command tried to delete Windows' built-in backups or turn off its repair tools. Ransomware does this so that files can't be recovered.",
        advice: "If you didn't do this yourself, disconnect from the internet and check that your own backups are safe.",
      };
    case "download_and_run":
      return {
        what: "A Windows command tool was told to fetch code or a script and run it right away. Attackers do this so that nothing is saved for a scanner to check. Some developer tools install this way too.",
        advice: "If you weren't installing something from a command window, close the program that started it and run a virus scan.",
      };
    case "protection_turned_off":
      return {
        what: "A command tried to turn off or weaken part of Windows' protection, or clear its security records. Attackers do this before doing something worse. A few games and developer tools ask for it too.",
        advice: "If you didn't ask for this, open Windows Security, turn protection back on, and run a scan.",
      };
    case "harmful_file_model":
      return {
        what: "403's detection model compared this program's file with hundreds of thousands of harmful and safe programs. It looks much more like the harmful ones, and nobody has signed it to say who made it.",
        advice: "The model can be wrong, most often about small or homemade tools. If you don't know this program, close it and run a virus scan. If you made it or trust where it came from, you can ignore this.",
      };
    case "learned_rule":
      return {
        what: "This program matched a rule that 403 learned from an earlier attack on this PC, so 403 froze it as it started.",
        advice: "Open the Guard page to end it. If you trust it, let it run there, and 403 forgets the rule.",
      };
    case "tier1_risk_score":
      return {
        what: "No single action broke a rule, but several small signs together looked unusual for this PC.",
        advice: "If you know the program, you can probably ignore this. If you don't, scan it.",
      };
    default:
      return {
        what: "403 noticed activity that matched one of its safety rules.",
        advice: "Check whether you recognize the program before you use it again.",
      };
  }
}

// One rule covers two behaviors, and the summary says which one was seen.
function explainCredentialAccess(summary: string): Explanation {
  const passwords = /lsass/i.test(summary);
  const backups = /vssadmin/i.test(summary);
  if (backups && !passwords) {
    return {
      what: "A command to delete Windows' built-in backup copies was used. Ransomware does this so that files can't be recovered.",
      advice: "If you didn't do this yourself, disconnect from the internet and check that your own backups are safe.",
    };
  }
  return {
    what: backups
      ? "This program opened the part of Windows that holds sign-in details, and used a command to delete Windows' built-in backup copies. Attackers do both."
      : "This program opened the part of Windows that holds sign-in details. Password stealers do this, and so do some security tools.",
    advice: "If you don't recognize the program, disconnect from the internet, then change your passwords from another device.",
  };
}

/** Reports only what the containment ledger confirms, not what a rule asked for. */
export function explainResponse(related: readonly ContainmentLedgerRecord[]): string {
  const active = new Set(
    related.filter((action) => action.status === "active").map((action) => action.action_kind),
  );
  const done: string[] = [];
  if (active.has("suspend_process_tree")) done.push("paused the program");
  if (active.has("quarantine_file")) done.push("moved the file to quarantine");
  if (active.has("block_outbound_ip")) done.push("blocked an internet address it was using");
  if (done.length > 0) return `403 ${done.join(" and ")}. You can undo this below.`;
  if (related.some((action) => action.action_kind === "suspend_process_tree" && action.status === "rolled_back")) {
    return "403 paused this program and you let it continue. 403 won't pause it again for changing files unless the program or 403 restarts.";
  }
  if (related.length > 0) return "403 stepped in earlier. No action is active now.";
  return "403 recorded this and didn't stop anything.";
}
