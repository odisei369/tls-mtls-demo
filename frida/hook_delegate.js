// hook_delegate.js — Intercept mTLS authentication challenges

var className = "TLSDemo.MTLSService";
var methodName = "- URLSession:didReceiveChallenge:completionHandler:";

var MTLSService = ObjC.classes[className];
if (!MTLSService) {
    console.log("[!] Class not found: " + className);
    // Swift name mangling — list all classes to find the right one
    console.log("[*] Searching for classes containing 'MTLS'...");
    for (var name in ObjC.classes) {
        if (name.indexOf("MTLS") !== -1) {
            console.log("    Found: " + name);
        }
    }
} else {
    var hook = MTLSService[methodName];
    Interceptor.attach(hook.implementation, {
        onEnter: function(args) {
            // args[0] = self, args[1] = _cmd, args[2] = session,
            // args[3] = challenge, args[4] = completionHandler
            var challenge = new ObjC.Object(args[3]);
            var protectionSpace = challenge.protectionSpace();
            var method = protectionSpace.authenticationMethod().toString();
            var host = protectionSpace.host().toString();
            var port = protectionSpace.port();

            console.log("\n[*] ===== Authentication Challenge =====");
            console.log("[*] Method: " + method);
            console.log("[*] Host:   " + host);
            console.log("[*] Port:   " + port);

            if (method === "NSURLAuthenticationMethodServerTrust") {
                var trust = protectionSpace.serverTrust();
                console.log("[*] Server trust object: " + trust);
                console.log("[*] (App will evaluate this against bundled CA)");
            }

            if (method === "NSURLAuthenticationMethodClientCertificate") {
                console.log("[*] >>> Server is requesting client certificate <<<");
                console.log("[*] The app will now present the P12 identity...");
            }
        }
    });
    console.log("[✓] Hooked " + className + " → " + methodName);
}
