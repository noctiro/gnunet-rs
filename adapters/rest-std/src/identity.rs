use crate::{
    Context, Error, OwnedRequest, Response,
    output::{Json, decoded, parse, service},
};
use gnunet_identity_client_host::{Client, Outcome, Progress, SecretKey};
use gnunet_native::entropy::NativeEntropy;
use gnunet_rest::route::Endpoint;
use gnunet_types::Error as Fault;
use std::future::poll_fn;
use tokio::time::Instant;
use zeroize::Zeroizing;
impl<I: gnunet_dns::Idna> Context<'_, I> {
    pub(crate) async fn identity(
        &self,
        request: OwnedRequest,
        until: u64,
        hard: Instant,
    ) -> Result<Response, Error> {
        use Endpoint::*;
        if request.endpoint == IdentityCreate {
            // Only the bounded JSON/field phase has C's IDENTITY_INVALID
            // classification. Allocation/resource faults retain their original
            // cause; no key decoding, entropy or native operation is inside it.
            let (name, kind, private) = parse(&request.body, self.limits.json, |root| {
                let spec = gnunet_rest::contracts::IdentityCreate::parse(root)?;
                let name = decoded(spec.name)?;
                let private = spec.private.map(decoded).transpose()?;
                Ok((name, spec.kind, private))
            })
            .map_err(identity_input)?;
            let key = if let Some(text) = private {
                // The existing decoded text owner is already zeroizing. Move
                // it directly; no ordinary private Vec/String copy is made.
                let mut raw = Zeroizing::new([0u8; 36]);
                gnunet_rest::text::decode(&text, &mut *raw)?;
                SecretKey::new(*raw)?
            } else {
                let mut entropy = NativeEntropy::default();
                SecretKey::generate(kind, &mut entropy).map_err(|error| {
                    entropy
                        .take_error()
                        .map_or(Error::Core(error), Error::Entropy)
                })?
            };
            let mut client = Client::new(
                self.instances.identity,
                self.sources.identity.duplicate()?,
                self.limits.identity,
            )?;
            let operation = client.create(&name, key, until)?;
            return id_result(&mut client, operation, hard, 201).await;
        }
        let directory = self.directory(hard).await?;
        if request.endpoint == Identities {
            let private = request.query(b"private", self.limits.bytes)?.is_some();
            let mut json = Json::new(self.limits.output_bytes)?;
            json.raw(b"[")?;
            for (n, ego) in directory.egos().enumerate() {
                if n >= self.limits.items {
                    return Err(Fault::Capacity.into());
                }
                if n != 0 {
                    json.raw(b",")?
                }
                ego_json(&mut json, &ego, private)?;
            }
            json.raw(b"]")?;
            return Ok(Response::json(json.bytes));
        }
        if request.endpoint == IdentitySign {
            let user = request
                .query(b"user", self.limits.bytes)?
                .ok_or_else(|| service(1))?;
            let data = request
                .query_bytes(b"data", self.limits.bytes)?
                .ok_or_else(|| service(1))?;
            let ego = directory
                .egos()
                .find(|e| e.name().eq_ignore_ascii_case(user.as_slice()))
                .ok_or_else(|| service(200))?;
            let signature = ego
                .secret()
                .sign_raw_eddsa(&data)
                .ok_or_else(|| service(200))?;
            let mut encoded = [0u8; 86];
            let length =
                gnunet_rest::base64::encode(signature.as_bytes(), &mut encoded, true, false)?;
            let mut json = Json::new(self.limits.output_bytes)?;
            json.raw(b"{\"signature\":")?;
            json.string(&encoded[..length])?;
            json.raw(b"}")?;
            return Ok(Response::json(json.bytes));
        }
        let public = matches!(
            request.endpoint,
            IdentityPublic | IdentityRenamePublic | IdentityDeletePublic
        );
        let mut selected = None;
        if public {
            let mut raw = [0u8; 36];
            gnunet_rest::text::decode(&request.suffix, &mut raw)?;
            gnunet_gnsrecord::ZoneKey::from_wire(&raw)?;
            for ego in directory.egos() {
                if ego.public_key()? == raw {
                    selected = Some(ego);
                    break;
                }
            }
        } else {
            selected = directory
                .egos()
                .find(|e| e.name().eq_ignore_ascii_case(request.suffix.as_slice()));
        }
        let ego = selected.ok_or_else(|| service(200))?;
        if matches!(request.endpoint, IdentityName | IdentityPublic) {
            let mut json = Json::new(self.limits.output_bytes)?;
            ego_json(
                &mut json,
                &ego,
                request.query(b"private", self.limits.bytes)?.is_some(),
            )?;
            return Ok(Response::json(json.bytes));
        }
        let mut client = Client::new(
            self.instances.identity,
            self.sources.identity.duplicate()?,
            self.limits.identity,
        )?;
        let operation = if matches!(request.endpoint, IdentityRenameName | IdentityRenamePublic) {
            let name = parse(&request.body, self.limits.json, |root| {
                decoded(gnunet_rest::contracts::identity_rename(root)?)
            })
            .map_err(identity_input)?;
            client.rename(ego.name(), &name, until)?
        } else {
            client.delete(ego.name(), until)?
        };
        id_result(&mut client, operation, hard, 204).await
    }
}
// Fixed identity_plugin.c rejects empty bodies, invalid JSON and invalid
// create/rename field shapes as GNUNET_EC_IDENTITY_INVALID (202). This helper
// is used only on those local body phases. In particular, a buffer/allocator,
// clock, entropy, imported-key codec or native failure is never recategorized.
fn identity_input(error: Error) -> Error {
    match error {
        Error::Core(Fault::InvalidInput | Fault::Malformed | Fault::Truncated) => service(202),
        original => original,
    }
}
fn ego_json(
    json: &mut Json,
    ego: &gnunet_identity_client_host::EgoView<'_, '_>,
    private: bool,
) -> Result<(), Error> {
    json.raw(b"{\"pubkey\":")?;
    json.base32(&ego.public_key()?)?;
    json.raw(b",\"name\":")?;
    json.string(ego.name())?;
    if private {
        json.raw(b",\"privkey\":")?;
        json.base32(ego.secret().expose_serialized())?;
    }
    json.raw(b"}")
}
async fn id_result<'id>(
    client: &mut Client<'id>,
    operation: gnunet_identity_client_host::Operation<'id>,
    hard: Instant,
    status: u16,
) -> Result<Response, Error> {
    loop {
        match poll_fn(|cx| client.poll(cx, Some(hard))).await? {
            Progress::Completed(c) if c.operation == operation => {
                let result = match c.outcome {
                    Outcome::Result { code: 0, .. } => Ok(Response::empty(status)),
                    Outcome::Result { code, .. } => Err(service(code)),
                    Outcome::Local {
                        reason,
                        submission,
                        result_code,
                        ..
                    } => Err(Error::IdentityRetired {
                        reason,
                        submission,
                        result_code,
                    }),
                    _ => Err(Error::Retired),
                };
                let _original_loss = client.close();
                return result;
            }
            Progress::Lost { cause, .. } => return Err(Error::IdentitySource(cause)),
            Progress::Unavailable(error) => return Err(Error::Native(error)),
            Progress::ConnectRetry { error, .. } => return Err(Error::Io(error)),
            Progress::Closed => return Err(Error::SourceLost),
            Progress::WaitDeadline => return Err(Error::Deadline),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_native::entropy::ProviderError;

    #[test]
    fn entropy_failure_keeps_provider_source_and_public_http_response() -> Result<(), Error> {
        let cause = ProviderError::UNSUPPORTED;
        let error = Error::Entropy(cause);
        assert_eq!(
            std::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<ProviderError>()),
            Some(&cause)
        );
        let response = crate::http::error_response(&error, Some(Endpoint::IdentityCreate), 128)?;
        assert_eq!(response.status, 502);
        assert_eq!(
            &*response.body,
            br#"{"error":"Original service operation failed","error_code":101}"#
        );
        Ok(())
    }
}
