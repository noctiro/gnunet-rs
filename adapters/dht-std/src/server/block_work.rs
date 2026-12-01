//! Reusable scratch for the node's built-in block validators.
use crate::Blocks;
use gnunet_block::{
    plugins::{Context, Work},
    pow,
    revocation::{Scratch, Workspace},
};
use gnunet_dht::service::BuiltinBlocks;
use gnunet_types::Error as Fault;

#[derive(Default)]
pub(super) struct BlockWork {
    pub(super) hello: gnunet_hello::Workspace,
    revocation: RevocationWorkspace,
}

impl BlockWork {
    pub(super) fn plugins<'a, 'w>(
        &'w mut self,
        blocks: &'a Blocks,
        hello_limits: gnunet_hello::Limits,
    ) -> BuiltinBlocks<'a, 'w> {
        BuiltinBlocks {
            context: Context::new(&blocks.plugins, blocks.group_profile),
            work: Work {
                hello: gnunet_hello::Scratch::Growable(&mut self.hello),
                hello_limits,
                hello_profile: blocks.hello_profile,
                pow: Scratch::Provider(&mut self.revocation),
            },
        }
    }
}

#[derive(Default)]
struct RevocationWorkspace(Vec<pow::Block>);

impl Workspace for RevocationWorkspace {
    fn blocks(&mut self) -> Result<&mut [pow::Block], Fault> {
        if self.0.is_empty() {
            self.0
                .try_reserve_exact(pow::MEMORY_BLOCKS)
                .map_err(|_| Fault::Capacity)?;
            self.0.resize_with(pow::MEMORY_BLOCKS, pow::Block::new);
        }
        Ok(&mut self.0)
    }
}
