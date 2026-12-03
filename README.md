# SurfacePHP Secure Storage

Optional Android plugin (`surfacephp/secure-storage`, MIT).

```php
use Surface\SecureStorage\SecureStorage;

SecureStorage::set('session', 'secret')->then(fn (bool $saved) => null);
SecureStorage::get('session')->then(fn (?string $value) => null);
SecureStorage::delete('session')->then(fn (bool $deleted) => null);
```

Call these operations in sequence when one depends on another. Each returns a `Surface\NativeRequest`. Missing entries return `null`; failures are delivered through the request's error handler.

Values (up to 65,536 UTF-16 code units) are encrypted using AES-256-GCM with an Android Keystore key, a fresh provider-generated IV and the logical key as authenticated associated data. Logical keys must be nonempty and at most 256 UTF-16 code units; their SHA-256 digests identify app-private preference entries. No additional permissions are needed. Keystore hardware backing is device-dependent. Ciphertext copied by Android backup cannot be decrypted if the original Keystore key is lost; reads fail in that case. Deletion removes the stored entry, without claiming physical secure erasure.
