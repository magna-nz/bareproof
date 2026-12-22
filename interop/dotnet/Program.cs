using Bareproof.Interop;

switch (args)
{
    case ["case", var folder]:
        await WriteCase.RunAsync(folder);
        return 0;
    case ["wallet", var program]:
        return await WalletRun.RunAsync(Path.GetFullPath(program));
    default:
        Console.Error.WriteLine("""
            usage: case <folder>             write a credential and proof for the Multipaz harness to check
                   wallet <harness program>  run the published Multipaz against our issuer and site, over HTTPS
            """);
        return 2;
}
