SBOM generation scores each component after reading its metadata, so lazy providers can finish assigning producer locations. The legacy API now uses those locations consistently for issues supplied as dictionaries, `ChainMap`, `UserDict` or `MappingProxyType` records.

Both SBOM APIs preserve findings and risk scores when a streamed path is inaccessible. They omit the hash and report a size of zero if a permission error or symlink loop prevents verification. A confirmed missing stream still uses the recorded size and hash.
