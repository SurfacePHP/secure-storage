package dev.surfacephp.plugins.secure_storage;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import dev.surfacephp.app.SurfacePlugin;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

public final class SecureStorage implements SurfacePlugin {
    private static final String ALIAS = "dev.surfacephp.secure_storage.v1";
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    private static SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey) store.getKey(ALIAS, null);
        if (!create) throw new IllegalStateException("Encryption key unavailable");
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
        return generator.generateKey();
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public void call(Activity activity, String operation, JSONObject payload, Consumer<JSONObject> complete) {
        Context context = activity.getApplicationContext();
        WORKER.execute(() -> {
            JSONObject result;
            try {
                Object input = payload.opt("key");
                if (!(input instanceof String) || ((String) input).isEmpty() || ((String) input).length() > 256)
                    throw new IllegalArgumentException();
                String name = (String) input;
                String entry = Base64.encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(bytes(name)), Base64.NO_WRAP);
                SharedPreferences prefs = context.getSharedPreferences("surface_secure_storage", Context.MODE_PRIVATE);
                Object value;
                switch (operation) {
                    case "set": {
                        Object plaintext = payload.opt("value");
                        if (!(plaintext instanceof String) || ((String) plaintext).length() > 65536)
                            throw new IllegalArgumentException();
                        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                        cipher.init(Cipher.ENCRYPT_MODE, key(true));
                        cipher.updateAAD(bytes(name));
                        String encrypted = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":"
                            + Base64.encodeToString(cipher.doFinal(bytes((String) plaintext)), Base64.NO_WRAP);
                        if (!prefs.edit().putString(entry, encrypted).commit()) throw new IllegalStateException();
                        value = true;
                        break;
                    }
                    case "get": {
                        String stored = prefs.getString(entry, null);
                        if (stored == null) {
                            value = JSONObject.NULL;
                            break;
                        }
                        String[] parts = stored.split(":", -1);
                        if (parts.length != 2) throw new IllegalStateException();
                        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, key(false),
                            new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
                        cipher.updateAAD(bytes(name));
                        value = new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), StandardCharsets.UTF_8);
                        break;
                    }
                    case "delete":
                        if (!prefs.edit().remove(entry).commit()) throw new IllegalStateException();
                        value = true;
                        break;
                    default:
                        throw new IllegalArgumentException();
                }
                result = new JSONObject().put("ok", true).put("value", value);
            } catch (Exception failure) {
                // Never return provider exception details or input values.
                try {
                    result = new JSONObject().put("ok", false).put("error",
                        failure instanceof IllegalArgumentException ? "Invalid secure storage operation or input"
                            : "Secure storage unavailable or encrypted data cannot be accessed");
                } catch (org.json.JSONException impossible) {
                    throw new IllegalStateException(impossible);
                }
            }
            complete.accept(result);
        });
    }
}
