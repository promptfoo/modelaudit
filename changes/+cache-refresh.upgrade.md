Cache keys now refresh file metadata on repeat requests, so repeated key generation may cost more. The five-second fingerprint memo is gone and `cached_fingerprints` reports zero. Batch lookup counts a repeated path once. The internal `BatchCacheOperations.key_generator` alias was removed. The first scan after upgrading ignores older scan results, even with a custom version context or an unchanged package version. This prevents reuse of retired native XGBoost checks and draft batch results stored against a later file identity. Batch writes bind the scanned identity before queueing each result. Keep the supplied identities stable throughout the call.

Cache entries for identical files under different paths are now separate. This prevents a cached result from hiding filename-dependent checks and may increase disk use.

Batch cache lookups now reject hits when a required scanner cannot load, just like ordinary lookups. Batch metadata prefetch no longer reads file contents. Cache statistics count existing entries even if the statistics file is missing. Low-level debug messages for hits now use the key prefix.

Custom scanners that return dictionary subclasses for metadata or details, or collection subclasses for findings, now skip cache storage. Return plain dictionaries and lists to retain caching. Plugin accessors may recycle a buffer and hide earlier incomplete findings.
