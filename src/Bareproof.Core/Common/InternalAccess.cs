using System.Runtime.CompilerServices;

// Lets the tests check the COSE signing input against the published RFC 9964 example.
[assembly: InternalsVisibleTo("Bareproof.Core.Tests")]

// These libraries share a few small helpers. They are always released together, with the same version.
[assembly: InternalsVisibleTo("Bareproof.Aws")]
[assembly: InternalsVisibleTo("Bareproof.Issuer")]
[assembly: InternalsVisibleTo("Bareproof.Issuer.AspNetCore")]
[assembly: InternalsVisibleTo("Bareproof.Verifier")]
[assembly: InternalsVisibleTo("Bareproof.Verifier.AspNetCore")]
[assembly: InternalsVisibleTo("Bareproof.Testing")]
