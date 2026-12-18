7-Zip scans now check junctions before extraction when a Python wrapper exposes archive metadata through a property or slot. Older draft results are ignored on the next scan. The built-in reader already exposed this metadata.

When a batch of 7-Zip results fails during lookup, ModelAudit retries individual member probes. An adapter can expose separate metadata for names and links. Keep its records stable for the duration of a scan.
