using System.Runtime.CompilerServices;

// The hosting package reads the size limit. They are always released together, with the same version.
[assembly: InternalsVisibleTo("Bareproof.Verifier.AspNetCore")]
[assembly: InternalsVisibleTo("Bareproof.Verifier.Tests")]
