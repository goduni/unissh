# Everyday SSH actions · #193

**Keep the expanded sidebar labeled.** Put profiles first, then Terminals,
SFTP and Keys & secrets together. Keep the remaining tools visible under
Tools & network. The October 31 Telegram report describes one person's
priorities. It does not identify a screen, platform or exit point.

## Walkthrough and changes

Source baseline `4218aca`, local setup through the first saved host.

| Surface | Evidence and decision | Trade-off |
| --- | --- | --- |
| [Sidebar](../client/src/shell/Shell.tsx#L1014) | All hosts already leads. Run and desktop MCP separated SFTP from Secrets, which gave no explicit cue for SSH keys. Move that row up and name keys. Let long group lists scroll above the pinned vault selector. | Run and MCP shift one position. Many groups can still push live indicators below the fold. Keep counts, dots, active routes, shortcuts and the existing compact rail. |
| [Hosts](../client/src/views/ViewHosts.tsx#L2415) | Import preceded creation inside the empty state. A saved card offered desktop actions on hover or focus, with a folder icon for SFTP. Lead with New host and show both actions by name for a sole profile (#195). | Costs a row for a single profile. Larger lists keep their density. Preserve distinct loading, filtered and empty states, host key warnings and explicit connection. |
| [Vault and Settings](../client/src/shell/Shell.tsx#L315) | The bottom switcher identifies the storage context. The title bar settings control advertises its shortcut. Group management is beside Hosts. None is required to add a first profile after local setup. | Keep these positions and access paths. Another settings or sync prompt would compete with New host. The settings icon still depends on its tooltip. |

A collapsed tools section could shorten the list but hide active tunnels,
pending MCP approvals and security destinations. Retain the visible rows
and SFTP attention badge. Keep transfer controls and session tabs unchanged.

## Evidence still needed

Chrome preview with dummy state at 1366×900 and 375×760 showed the desktop
grouping, empty Hosts guidance and labeled single-profile actions. The
narrow Russian editor retained the authentication hint and host key notice.
The mobile preview exposed duplicate Connect actions, corrected and checked
again. No native sessions, transfers or participant tests ran in this preview.

Use the [first-run tasks](issue-195-first-run.md#how-to-decide) and ask
participants to locate a key without prompting. Record first choices, time
to shell and directory, and missed warnings. Ask experienced users to find
Run and identify a live tunnel with many groups. Compare with the baseline
before considering further disclosure.
