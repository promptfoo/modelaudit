Cache keys now refresh file metadata on repeat requests, so repeated key generation may cost more. The five-second fingerprint memo is gone and `cached_fingerprints` reports zero.

Cache entries for identical files under different paths are now separate. This prevents a cached result from hiding filename-dependent checks and may increase disk use.

Cache statistics count existing entries even if the statistics file is missing. Low-level debug messages for hits now use the key prefix.

Custom scanners that return dictionary subclasses for metadata or details, or collection subclasses for findings, now skip cache storage. Return plain dictionaries and lists to retain caching. Plugin accessors may recycle a buffer and hide earlier incomplete findings.
