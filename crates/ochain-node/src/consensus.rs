use std::sync::Arc;

use alloy_primitives::B256;
use reth_ethereum::{
    EthPrimitives,
    chainspec::{EthChainSpec, EthereumHardforks},
    consensus::{
        Consensus, ConsensusError, EthBeaconConsensus, FullConsensus, HeaderValidator,
        ReceiptRootBloom, TransactionRoot,
        validation::{
            validate_against_parent_4844, validate_against_parent_eip1559_base_fee,
            validate_against_parent_gas_limit, validate_against_parent_hash_number,
        },
    },
    node::{
        api::{FullNodeTypes, NodeTypes},
        builder::{BuilderContext, components::ConsensusBuilder},
    },
    primitives::{Block, BlockHeader, NodePrimitives, RecoveredBlock, SealedBlock, SealedHeader},
};
use reth_execution_types::BlockExecutionResult;

#[derive(Debug, Clone)]
pub struct OchainConsensus<ChainSpec> {
    inner: EthBeaconConsensus<ChainSpec>,
}

impl<ChainSpec: EthChainSpec + EthereumHardforks> OchainConsensus<ChainSpec> {
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self {
            inner: EthBeaconConsensus::new(chain_spec),
        }
    }
}

impl<ChainSpec, N> FullConsensus<N> for OchainConsensus<ChainSpec>
where
    ChainSpec:
        Send + Sync + EthChainSpec<Header = N::BlockHeader> + EthereumHardforks + std::fmt::Debug,
    N: NodePrimitives,
{
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<N::Block>,
        result: &BlockExecutionResult<N::Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        <EthBeaconConsensus<ChainSpec> as FullConsensus<N>>::validate_block_post_execution(
            &self.inner,
            block,
            result,
            receipt_root_bloom,
            block_access_list_hash,
        )
    }
}

impl<B, ChainSpec> Consensus<B> for OchainConsensus<ChainSpec>
where
    B: Block,
    ChainSpec: EthChainSpec<Header = B::Header> + EthereumHardforks + std::fmt::Debug + Send + Sync,
{
    fn validate_body_against_header(
        &self,
        body: &B::Body,
        header: &SealedHeader<B::Header>,
    ) -> Result<(), ConsensusError> {
        <EthBeaconConsensus<ChainSpec> as Consensus<B>>::validate_body_against_header(
            &self.inner,
            body,
            header,
        )
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<B>) -> Result<(), ConsensusError> {
        self.inner.validate_block_pre_execution(block)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<B>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        self.inner
            .validate_block_pre_execution_with_tx_root(block, transaction_root)
    }
}

impl<H, ChainSpec> HeaderValidator<H> for OchainConsensus<ChainSpec>
where
    H: BlockHeader,
    ChainSpec: EthChainSpec<Header = H> + EthereumHardforks + std::fmt::Debug + Send + Sync,
{
    fn validate_header(&self, header: &SealedHeader<H>) -> Result<(), ConsensusError> {
        self.inner.validate_header(header)
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<H>,
        parent: &SealedHeader<H>,
    ) -> Result<(), ConsensusError> {
        validate_against_parent_hash_number(header.header(), parent)?;

        if header.timestamp() < parent.timestamp() {
            return Err(ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp(),
                timestamp: header.timestamp(),
            });
        }

        validate_against_parent_gas_limit(header, parent, self.inner.chain_spec())?;
        validate_against_parent_eip1559_base_fee(
            header.header(),
            parent.header(),
            self.inner.chain_spec(),
        )?;

        if let Some(blob_params) = self
            .inner
            .chain_spec()
            .blob_params_at_timestamp(header.timestamp())
        {
            validate_against_parent_4844(header.header(), parent.header(), blob_params)?;
        }

        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct OchainConsensusBuilder;

impl<Node> ConsensusBuilder<Node> for OchainConsensusBuilder
where
    Node: FullNodeTypes<
        Types: NodeTypes<ChainSpec: EthChainSpec + EthereumHardforks, Primitives = EthPrimitives>,
    >,
{
    type Consensus = Arc<OchainConsensus<<Node::Types as NodeTypes>::ChainSpec>>;

    async fn build_consensus(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::Consensus> {
        Ok(Arc::new(OchainConsensus::new(ctx.chain_spec())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use alloy_genesis::Genesis;
    use reth_ethereum::chainspec::{Chain, ChainSpecBuilder};

    fn test_spec() -> Arc<reth_ethereum::chainspec::ChainSpec> {
        Arc::new(
            ChainSpecBuilder::default()
                .chain(Chain::from_id(133701))
                .genesis(Genesis::default())
                .prague_activated()
                .build(),
        )
    }

    #[test]
    fn allows_equal_timestamp_and_rejects_past_timestamp() {
        let consensus = OchainConsensus::new(test_spec());
        let parent_hdr = Header {
            number: 1,
            timestamp: 1_760_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent_hdr.clone());

        let expected_base_fee = consensus
            .inner
            .chain_spec()
            .next_block_base_fee(parent.header(), parent.timestamp)
            .unwrap();

        let same_second_child = SealedHeader::seal_slow(Header {
            number: 2,
            parent_hash: parent.hash(),
            timestamp: parent.timestamp,
            gas_limit: parent.gas_limit,
            base_fee_per_gas: Some(expected_base_fee),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        });
        consensus
            .validate_header_against_parent(&same_second_child, &parent)
            .expect("same-second soft block must be valid");

        let past_child = SealedHeader::seal_slow(Header {
            number: 2,
            parent_hash: parent.hash(),
            timestamp: parent.timestamp - 1,
            gas_limit: parent.gas_limit,
            base_fee_per_gas: Some(expected_base_fee),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        });
        assert!(matches!(
            consensus.validate_header_against_parent(&past_child, &parent),
            Err(ConsensusError::TimestampIsInPast { .. })
        ));
    }
}
