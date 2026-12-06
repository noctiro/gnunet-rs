# gnunet-transport-certificate-creation

Generate the PEM credentials for GNUnet HTTPS transport. Desktop packages
install this command in `bin`; it takes the key path first and the certificate
path second.

## Generate a pair

```sh
gnunet-transport-certificate-creation /private/gnunet/https.key /private/gnunet/https.crt
```

Set `[communicator-http3] KEY_FILE` and `CERT_FILE` to the respective paths.
The command reads no GNUnet configuration. Each successful invocation
generates a fresh P-256 private key in unencrypted PKCS#8 PEM and a matching
self-signed X.509 certificate in PEM.

## Replace an existing pair

Choose distinct paths under directories you control. Missing parents are
created privately, and new key files have private native permissions
(Unix mode `0600`, a private DACL on Windows). Existing regular files may be
replaced; symlinks and aliased outputs are rejected.

Stop readers and exclude other changes to the output directories while
generating or rotating the pair. Publication is atomic for each file, but
the two files are replaced separately. If the command fails or is interrupted,
rerun it with both paths and wait for success before loading the credentials.
