//! Custom fillers for the Seismic provider
//!
//! Normally fillers go in alloy-provider, but we need to put them here because
//! we need it to impl RecommendedFillers for the [`Seismic`] network.

use crate::seismic_network::SeismicNetwork;
use alloy_network::{primitives::HeaderResponse, BlockResponse, Network, TransactionBuilder};
use alloy_provider::{
    fillers::{FillerControlFlow, GasFillable, TxFiller},
    Provider, SendableTx,
};
use alloy_transport::TransportResult;
use futures::FutureExt;
use seismic_alloy_consensus::{InputDecryptionElements, TxSeismicElements};
use std::future::IntoFuture;

pub use alloy_provider::fillers::GasFiller;

/// Number of blocks in the future when a seismic transaction expires
const BLOCKS_WINDOW: u64 = 100;

/// A wrapper for alloy_provider::fillers::GasFiller that handles gas for seismic transactions
/// Seismic tx need to be treated like a legacy tx
#[derive(Clone, Copy, Debug, Default)]
pub struct SeismicGasFiller(GasFiller);

impl SeismicGasFiller {
    /// copy and pasted from gas filler becuase it was private
    async fn seismic_prepare_legacy<P, N>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<GasFillable>
    where
        P: Provider<N>,
        N: SeismicNetwork,
        <N as Network>::UnsignedTx: Send + Sync,
    {
        let gas_price_fut = tx.gas_price().map_or_else(
            || provider.get_gas_price().right_future(),
            |gas_price| async move { Ok(gas_price) }.left_future(),
        );

        let gas_limit_fut = tx.gas_limit().map_or_else(
            || provider.estimate_gas(tx.clone()).into_future().right_future(),
            |gas_limit| async move { Ok(gas_limit) }.left_future(),
        );

        let (gas_price, gas_limit) = futures::try_join!(gas_price_fut, gas_limit_fut)?;

        Ok(GasFillable::Legacy { gas_limit, gas_price })
    }

    fn is_seismic_tx<N>(&self, tx: &N::TransactionRequest) -> bool
    where
        N: SeismicNetwork,
        N::TransactionRequest: InputDecryptionElements,
        <N as Network>::UnsignedTx: Send + Sync,
    {
        // TODO: it is probably more correct to check the tx type instead,
        // but we probably will get an error anyway if we have either combo of:
        // - a seismic tx with no decryption elements
        // - a non-seismic tx with decryption elements

        N::is_seismic_tx_type(tx.output_tx_type()) || tx.get_decryption_elements().is_ok()
    }
}

impl<N: SeismicNetwork> TxFiller<N> for SeismicGasFiller
where
    <N as Network>::TransactionRequest: InputDecryptionElements,
    <N as Network>::UnsignedTx: Send + Sync,
{
    type Fillable = GasFillable;

    fn status(&self, tx: &<N as Network>::TransactionRequest) -> FillerControlFlow {
        if self.is_seismic_tx::<N>(tx) {
            // tx is a seismic transaction, repeat logic for legacy tx
            if tx.gas_price().is_some() && tx.gas_limit().is_some() {
                return FillerControlFlow::Finished;
            } else {
                return FillerControlFlow::Ready;
            }
        } else {
            <GasFiller as TxFiller<N>>::status(&self.0, tx)
        }
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &<N as Network>::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        if self.is_seismic_tx::<N>(tx) {
            // tx is a seismic transaction, repeat logic for legacy tx
            SeismicGasFiller::seismic_prepare_legacy(self, provider, tx).await
        } else {
            GasFiller::prepare(&self.0, provider, tx).await
        }
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        GasFiller::fill(&self.0, fillable, tx).await
    }
}

/// Filler for seismic transaction elements (recent_block_hash, expires_at_block, etc.)
#[derive(Clone, Copy, Debug, Default)]
pub struct SeismicElementsFiller;

/// The fillable data for seismic elements
#[derive(Clone, Debug)]
pub struct SeismicElementsFillable {
    pub recent_block_hash: alloy_primitives::B256,
    pub expires_at_block: u64,
}

impl<N: SeismicNetwork> TxFiller<N> for SeismicElementsFiller
where
    N::TransactionRequest: InputDecryptionElements,
    N::UnsignedTx: Send + Sync,
    N::BlockResponse: BlockResponse,
{
    type Fillable = Option<SeismicElementsFillable>;

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        // Only fill if this is a seismic transaction type
        if !N::is_seismic_tx_type(tx.output_tx_type()) {
            return FillerControlFlow::Finished;
        }

        // Check if seismic_elements are already set
        if let Some(elements) = N::get_seismic_elements(tx) {
            // If recent_block_hash and expires_at_block are set, we're done
            if elements.recent_block_hash != alloy_primitives::B256::ZERO
                && elements.expires_at_block != 0
            {
                return FillerControlFlow::Finished;
            }
        }

        FillerControlFlow::Ready
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        // Only prepare if this is a seismic transaction
        if !N::is_seismic_tx_type(tx.output_tx_type()) {
            return Ok(None);
        }

        // Get current block info
        let block_number = provider.get_block_number().await?;
        let block = provider
            .get_block_by_number(block_number.into())
            .await?
            .ok_or_else(|| {
                alloy_transport::TransportErrorKind::custom_str("Block not found")
            })?;
        let recent_block_hash = block.header().hash();

        Ok(Some(SeismicElementsFillable {
            recent_block_hash,
            expires_at_block: block_number + BLOCKS_WINDOW,
        }))
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        mut tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        if let Some(fillable_data) = fillable {
            if let Some(builder) = tx.as_mut_builder() {
                // Get existing seismic_elements or create new ones
                let mut elements = N::get_seismic_elements(builder).unwrap_or_else(|| {
                    let encryption_keypair = TxSeismicElements::get_rand_encryption_keypair();
                    TxSeismicElements::default()
                        .with_encryption_pubkey(encryption_keypair.public_key())
                        .with_encryption_nonce(TxSeismicElements::get_rand_encryption_nonce())
                        .with_message_version(0)
                        .with_signed_read(false)
                });

                // Update block-related fields
                elements = elements
                    .with_recent_block_hash(fillable_data.recent_block_hash)
                    .with_expires_at_block(fillable_data.expires_at_block);

                // Set the updated elements
                N::set_seismic_elements(builder, elements);
            }
        }
        Ok(tx)
    }
}
