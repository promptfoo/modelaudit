ModelAudit keeps distinct PickleScan global references when repeated members share a name and opcode offset. SARIF fingerprints for global references found after the opcode limit now include bounded Python identifiers, nesting depth and nearby execution evidence. They may appear new on the first comparison with an older report.

ModelAudit now requires `modelaudit-picklescan>=0.3.0,<0.4.0`. Upgrade ModelAudit with its dependencies, update any separate PickleScan pin and rescan affected archives.
