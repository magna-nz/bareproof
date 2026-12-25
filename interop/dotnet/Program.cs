using Bareproof.Interop;

switch (args)
{
    case ["case", var folder]:
        await WriteCase.RunAsync(folder);
        return 0;
    case ["wallet", var program]:
        return await WalletRun.RunAsync(Path.GetFullPath(program));
    case ["phone", var program]:
        return await WalletRun.RunAsync(Path.GetFullPath(program), phone: true);
    case ["nginx", var configs, .. var image]:
        return await NginxRun.RunAsync(configs, image is [var name] ? name : "nginx:stable-alpine");
    default:
        Console.Error.WriteLine("""
            usage: case <folder>             write a credential and proof for the Multipaz harness to check
                   wallet <harness program>  run the published Multipaz against our issuer and site, over HTTPS
                   phone <script>            the same with Multipaz on an Android phone, and with the app killed half way
                   nginx <config folder> [image]
                                             run the test wallet against our issuer and site behind nginx, in Docker
            """);
        return 2;
}
