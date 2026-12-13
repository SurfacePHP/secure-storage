<p align="center">
  <a href="https://github.com/SurfacePHP/surface"><img src="docs/banner.svg" alt="SurfacePHP Secure Storage" width="100%"></a>
</p>

<p align="center"><strong>Store small secrets using the platform’s protected storage.</strong></p>

<p align="center">
  <a href="https://packagist.org/packages/surfacephp/secure-storage"><img alt="Packagist downloads" src="https://img.shields.io/packagist/dt/surfacephp/secure-storage?style=flat-square&amp;logo=packagist"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="src/SecureStorage.php">PHP API</a> ·
  <a href="https://github.com/SurfacePHP/surface/blob/main/docs/plugins.md">Plugin guide</a> ·
  <a href="LICENSE">MIT</a> ·
  <a href="#sponsors">Sponsors</a>
</p>

## Installation

```sh
composer require surfacephp/secure-storage
```

Rebuild your app. [Platform support](https://github.com/SurfacePHP/surface/blob/main/docs/plugin-platforms.md)

## Usage

Check for a saved session without printing its value:

```php
use Surface\SecureStorage\SecureStorage;

SecureStorage::get('session')->then(function (?string $token): void {
    echo $token === null ? 'Sign in' : 'Session found';
});
```

<details>
<summary>API notes and limitations</summary>

Use `SecureStorage::set($key, $value)` to save a value and `SecureStorage::delete($key)` to remove it.

Call these operations in sequence when one depends on another. Each returns a `Surface\NativeRequest`. Missing entries return `null`; failures are delivered through the request's error handler.

Values (up to 65,536 UTF-16 code units) are encrypted using AES-256-GCM with an Android Keystore key, a fresh provider-generated IV and the logical key as authenticated associated data. Logical keys must be nonempty and at most 256 UTF-16 code units; their SHA-256 digests identify app-private preference entries. No additional permissions are needed. Keystore hardware backing is device-dependent. Ciphertext copied by Android backup cannot be decrypted if the original Keystore key is lost; reads fail in that case. Deletion removes the stored entry, without claiming physical secure erasure.

</details>

## Sponsors

**Fully funded by [Layeron](https://layeron.dev).** · [Open Collective](https://opencollective.com/surfacephp) · [Become a sponsor](https://github.com/SurfacePHP/surface#sponsors)
