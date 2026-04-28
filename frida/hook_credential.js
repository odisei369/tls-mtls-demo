// hook_credential.js — Intercept the credential being presented

var className = "TLSDemo.MTLSService";
var methodName = "- URLSession:didReceiveChallenge:completionHandler:";

var MTLSService = ObjC.classes[className];
var hook = MTLSService[methodName];

Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        var challenge = new ObjC.Object(args[3]);
        var method = challenge.protectionSpace().authenticationMethod().toString();

        if (method === "NSURLAuthenticationMethodClientCertificate") {
            // The completionHandler is a block — we can replace it
            var origHandler = new ObjC.Block(args[4]);
            var origInvoke = origHandler.implementation;

            origHandler.implementation = function(disposition, credential) {
                if (credential) {
                    var cred = new ObjC.Object(credential);
                    console.log("\n[*] ===== Client Credential Intercepted =====");
                    console.log("[*] Credential: " + cred.toString());
                    console.log("[*] Identity:   " + cred.identity());
                    console.log("[*] Has identity: " + (cred.identity() ? "YES" : "NO"));
                }
                // Pass it through — don't break the connection
                origInvoke(disposition, credential);
            };
        }
    }
});
console.log("[✓] Credential interceptor active");
