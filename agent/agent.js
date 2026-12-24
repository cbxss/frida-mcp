import Java from "frida-java-bridge";

// Frida 17 has no global Java; code evaluated by runJava expects one.
globalThis.Java = Java;

// Reading Java.available throws when the bridge doesn't support this runtime.
// Only the Java operations should fail then, not the whole agent.
function requireJava() {
    let available;
    try {
        available = Java.available;
    } catch (e) {
        throw new Error("Java runtime not supported by frida-java-bridge: " + e.message);
    }
    if (!available) {
        throw new Error("Java runtime not available");
    }
}

// Describe a hooked argument or return value. Byte arrays are shown as hex.
function formatValue(value, type) {
    try {
        if (value !== null && type.className === '[B') {
            const hex = Array.from(value).map(b => (b & 0xff).toString(16).padStart(2, '0')).join('');
            return 'bytes[' + value.length + ']:' + hex.substring(0, 64);
        }
        return String(value).substring(0, 100);
    } catch (e) {
        return '<error>';
    }
}

rpc.exports = {
    // Memory operations
    memoryListModules() {
        return Process.enumerateModules().map(m => ({
            name: m.name,
            base: m.base.toString(),
            size: m.size,
            path: m.path
        }));
    },

    memoryListExports(moduleName) {
        const mod = Process.findModuleByName(moduleName);
        if (!mod) return [];
        return mod.enumerateExports().map(e => ({
            name: e.name,
            address: e.address.toString(),
            type: e.type
        }));
    },

    memorySearch(pattern, isString) {
        const results = [];
        const searchPattern = isString
            ? pattern.split('').map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ')
            : pattern;

        Process.enumerateRanges('r--').forEach(range => {
            try {
                const matches = Memory.scanSync(range.base, range.size, searchPattern);
                matches.forEach(match => {
                    results.push({
                        address: match.address.toString(),
                        size: match.size
                    });
                });
            } catch (e) {}
        });
        return results.slice(0, 100);
    },

    memoryRead(address, size) {
        const addr = ptr(address);
        const bytes = addr.readByteArray(size);
        if (!bytes) return '';
        return Array.from(new Uint8Array(bytes))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    },

    // Android/Java hooking
    androidHookingGetClasses() {
        requireJava();
        const classes = [];
        Java.performNow(() => {
            Java.enumerateLoadedClasses({
                onMatch(className) {
                    classes.push(className);
                },
                onComplete() {}
            });
        });
        return classes;
    },

    androidHookingGetClassMethods(className) {
        requireJava();
        const methods = [];
        Java.performNow(() => {
            const declaredMethods = Java.use(className).class.getDeclaredMethods();
            for (let i = 0; i < declaredMethods.length; i++) {
                methods.push(declaredMethods[i].getName());
            }
        });
        return methods;
    },

    androidHookingEnumerate(pattern) {
        requireJava();
        const results = [];
        const lowerPattern = pattern.toLowerCase();
        Java.performNow(() => {
            Java.enumerateLoadedClasses({
                onMatch(className) {
                    if (className.toLowerCase().includes(lowerPattern)) {
                        results.push(className);
                    }
                },
                onComplete() {}
            });
        });
        return results.slice(0, 100);
    },

    androidHookingWatch(pattern, dumpArgs, dumpBacktrace, dumpReturn) {
        requireJava();
        const parts = pattern.split('!');
        const className = parts[0];
        const methodName = parts[1] || '*';

        Java.performNow(() => {
            const clazz = Java.use(className);
            const declaredMethods = clazz.class.getDeclaredMethods();
            const methodNames = methodName === '*'
                ? Array.from({ length: declaredMethods.length }, (_, i) => declaredMethods[i].getName())
                : [methodName];

            methodNames.forEach(mName => {
                if (clazz[mName] === undefined) {
                    throw new Error('Method not found: ' + className + '.' + mName);
                }
                const overloads = clazz[mName].overloads;
                overloads.forEach(overload => {
                    overload.implementation = function(...args) {
                        let msg = '[HOOK] ' + className + '.' + mName + '(';
                        if (dumpArgs) {
                            msg += args.map((arg, i) => formatValue(arg, overload.argumentTypes[i])).join(', ');
                        }
                        msg += ')';

                        if (dumpBacktrace) {
                            msg += '\n' + Java.use('android.util.Log')
                                .getStackTraceString(Java.use('java.lang.Exception').$new());
                        }

                        let result;
                        try {
                            result = this[mName].apply(this, args);
                        } catch (e) {
                            send(msg + ' => threw ' + e.message);
                            throw e;
                        }

                        if (dumpReturn && result !== undefined) {
                            msg += ' => ' + formatValue(result, overload.returnType);
                        }

                        send(msg);
                        return result;
                    };
                });
            });
            send('[+] Hooked: ' + pattern);
        });
    },

    androidSslpinningDisable() {
        requireJava();
        Java.performNow(() => {
            const TrustManager = Java.registerClass({
                name: 'com.mcp.TrustManager',
                implements: [Java.use('javax.net.ssl.X509TrustManager')],
                methods: {
                    checkClientTrusted(chain, authType) {},
                    checkServerTrusted(chain, authType) {},
                    getAcceptedIssuers() { return []; }
                }
            });

            const SSLContext = Java.use('javax.net.ssl.SSLContext');
            const TrustManagers = Java.array('javax.net.ssl.TrustManager', [TrustManager.$new()]);

            SSLContext.init.overload(
                '[Ljavax.net.ssl.KeyManager;',
                '[Ljavax.net.ssl.TrustManager;',
                'java.security.SecureRandom'
            ).implementation = function(km, tm, sr) {
                this.init(km, TrustManagers, sr);
            };

            send('[+] SSL pinning disabled');
        });
    },

    androidHookingGetCurrentActivity() {
        requireJava();
        let activity = '';
        Java.performNow(() => {
            const thread = Java.use('android.app.ActivityThread').currentActivityThread();
            const Record = Java.use('android.app.ActivityThread$ActivityClientRecord');
            const records = thread.mActivities.value.values().toArray();
            for (let i = 0; i < records.length; i++) {
                const record = Java.cast(records[i], Record);
                if (!record.paused.value && record.activity.value !== null) {
                    activity = record.activity.value.getClass().getName();
                }
            }
        });
        if (!activity) {
            throw new Error("No activity of this app is in the foreground");
        }
        return activity;
    },

    // File operations
    fileLs(path) {
        requireJava();
        const results = [];
        Java.performNow(() => {
            const File = Java.use('java.io.File');
            const dir = File.$new(path);
            const files = dir.listFiles();
            if (files) {
                for (let i = 0; i < files.length; i++) {
                    results.push({
                        name: files[i].getName(),
                        isDir: files[i].isDirectory(),
                        size: Number(files[i].length().toString()),  // long arrives as Int64
                        path: files[i].getAbsolutePath()
                    });
                }
            }
        });
        return results;
    },

    fileRead(path) {
        requireJava();
        let content = '';
        Java.performNow(() => {
            const FileInputStream = Java.use('java.io.FileInputStream');
            const BufferedReader = Java.use('java.io.BufferedReader');
            const InputStreamReader = Java.use('java.io.InputStreamReader');

            const fis = FileInputStream.$new(path);
            const reader = BufferedReader.$new(InputStreamReader.$new(fis));
            const lines = [];
            let line;
            while ((line = reader.readLine()) !== null) {
                lines.push(line);
            }
            reader.close();
            content = lines.join('\n');
        });
        return content;
    },

    fileDownload(path) {
        return File.readAllBytes(path);
    },

    // Run arbitrary code within Java.performNow context
    // Code should set `result` variable to return a value
    runJava(code) {
        requireJava();
        let result = null;
        let error = null;
        Java.performNow(() => {
            try {
                // Execute the code - it can use Java.use(), Java.choose(), etc.
                // and should assign to `result` to return a value
                result = eval(code);
            } catch(e) {
                error = e.message;
            }
        });
        if (error) {
            throw new Error(error);
        }
        return result;
    },

    // Dump all methods, fields, and constructors of a Java class
    dumpClass(className) {
        requireJava();
        const result = { methods: [], fields: [], constructors: [] };
        Java.performNow(() => {
            const clazz = Java.use(className);
            const jClass = clazz.class;

            // Methods
            const methods = jClass.getDeclaredMethods();
            for (let i = 0; i < methods.length; i++) {
                result.methods.push(methods[i].toString());
            }

            // Fields
            const fields = jClass.getDeclaredFields();
            for (let i = 0; i < fields.length; i++) {
                result.fields.push(fields[i].toString());
            }

            // Constructors
            const ctors = jClass.getDeclaredConstructors();
            for (let i = 0; i < ctors.length; i++) {
                result.constructors.push(ctors[i].toString());
            }
        });
        return result;
    },

    // Search Java heap for instances of a class
    heapSearch(className, maxResults) {
        requireJava();
        const results = [];
        const limit = maxResults || 10;
        Java.performNow(() => {
            Java.choose(className, {
                onMatch(instance) {
                    if (results.length < limit) {
                        const info = { handle: instance.$h || instance.toString() };
                        try {
                            info.toString = instance.toString();
                        } catch (e) {}
                        try {
                            info.class = instance.getClass().getName();
                        } catch (e) {}
                        results.push(info);
                    }
                },
                onComplete() {}
            });
        });
        return { instances: results };
    },

    // List Android Keystore entries
    keystoreList() {
        requireJava();
        const entries = [];
        let error = null;
        Java.performNow(() => {
            try {
                const KeyStore = Java.use('java.security.KeyStore');
                const ks = KeyStore.getInstance('AndroidKeyStore');
                ks.load(null);
                const aliases = ks.aliases();
                while (aliases.hasMoreElements()) {
                    const alias = aliases.nextElement();
                    entries.push(alias.toString());
                }
            } catch (e) {
                error = e.message;
            }
        });
        if (error) {
            return { keystore_entries: [], error: error };
        }
        return { keystore_entries: entries };
    }
};

send('[+] frida-mcp agent loaded');
