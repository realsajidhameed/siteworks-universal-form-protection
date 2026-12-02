<?php
// Run only in a trusted release environment. Never print or commit the private key.
$root=dirname(__DIR__); $raw=file_get_contents($root.'/dist/release-manifest.json');
$secret=base64_decode((string)getenv('SWUFP_RELEASE_SIGNING_KEY'),true);
if (!is_string($secret)||strlen($secret)!==SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) { fwrite(STDERR,"Missing/invalid signing secret\n");exit(1); }
$config=file_get_contents($root.'/siteworks-universal-form-protection/includes/config.php');
preg_match("/const RELEASE_PUBLIC_KEY = '([^']*)';/",$config,$m);
if (!hash_equals(base64_encode(sodium_crypto_sign_publickey_from_secretkey($secret)),$m[1]??'')) { fwrite(STDERR,"Signing key does not match pinned public key\n");exit(1); }
file_put_contents($root.'/dist/release-manifest.sig',base64_encode(sodium_crypto_sign_detached($raw,$secret))."\n");sodium_memzero($secret);
