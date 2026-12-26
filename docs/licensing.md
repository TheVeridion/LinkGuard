# Project and third-party licensing

TheVeridion authorized the MIT license for LinkGuard as the project owner. The license text and copyright notice are recorded in [LICENSE](../LICENSE). The initial distribution is source code and Dockerfile only, not a binary image.

The Docker base carries Debian packages with individual copyright files and the PSF license for CPython. The inventories identify the exact source package versions and license declarations. The application wheels retain their license files, including notices and mixed-license terms. Preserve those notices and review reciprocal obligations for binaries in a distributed image, including corresponding source or offer requirements where applicable. Check component redistribution terms independently of the project's MIT license.

## Third-party data

The RC5 stores the unmodified Public Suffix List as data under [MPL 2.0](https://mozilla.org/MPL/2.0/) with its upstream notice. The RDAP bootstrap is a snapshot of the public IANA DNS registry. Their provenance and hashes are documented with the deployment notes.
