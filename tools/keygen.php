<?php
// Write a signing secret to a NEW external file, with owner-only permissions.
if ($argc!==2 || file_exists($argv[1])) { fwrite(STDERR,"Usage: php tools/keygen.php /secure/external/new-signing-key.txt\n");exit(1); }
$pair=sodium_crypto_sign_keypair(); $old=umask(0077);$f=fopen($argv[1],'x');if(!$f)exit(1);fwrite($f,base64_encode(sodium_crypto_sign_secretkey($pair))."\n");fclose($f);umask($old);echo 'Public key: '.base64_encode(sodium_crypto_sign_publickey($pair))."\n";sodium_memzero($pair);
