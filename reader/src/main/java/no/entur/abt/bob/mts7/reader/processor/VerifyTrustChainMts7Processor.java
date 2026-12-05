package no.entur.abt.bob.mts7.reader.processor;

import java.util.concurrent.Executor;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;

/**
 * 
 * Processor for MTS7 card integrity check which includes the root certificates.
 * <p>
 * With <code>trustUnknownRootKeys</code>, a card whose root key is not among the issuer keys is accepted if it proves that it has the private key; see
 * {@linkplain VerifyTrustChainMts7ProcessorFactory}.
 * <p>
 * A processor is for one card only.
 * 
 */

public class VerifyTrustChainMts7Processor extends AbstractMts7Processor {

	protected final ParticipantPublicKeys participantPublicKeys;
	protected final boolean trustUnknownRootKeys;
	protected final UnknownIssuerKeyPolicy unknownIssuerKeyPolicy;
	protected final IccPublicKeyFactory iccSignatureFactory;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final Mts7CardEnricher enricher;

	protected final ThumbprintFactory thumbprintFactory;
	protected final RevokedCards revokedCards;
	protected final Mts7CardVerifier verifier;

	public VerifyTrustChainMts7Processor(ParticipantPublicKeys participantPublicKeys, IccPublicKeyFactory factory, Mts7CardEnricher enricher,
			CBORMapper cborMapper, ThumbprintFactory thumbprintFactory, Executor executor) {
		this(participantPublicKeys, false, factory, enricher, cborMapper, thumbprintFactory, executor);
	}

	public VerifyTrustChainMts7Processor(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys, IccPublicKeyFactory factory,
			Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory, Executor executor) {
		this(participantPublicKeys, trustUnknownRootKeys, UnknownIssuerKeyPolicy.blameCardIfKeysLoaded(), factory, enricher, cborMapper, thumbprintFactory,
				executor);
	}

	public VerifyTrustChainMts7Processor(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, Executor executor) {
		this(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy, factory, enricher, cborMapper, thumbprintFactory, executor, null);
	}

	public VerifyTrustChainMts7Processor(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, Executor executor, RevokedCards revokedCards) {
		this(Mts7CardVerifier.trustChain(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy, factory, enricher, cborMapper, thumbprintFactory,
				revokedCards), executor);
	}

	/**
	 * Constructor.
	 *
	 * @param verifier the checks which the card is taken through, which verify the trust chain; shared by the processors of a factory
	 * @param executor executor for the processor
	 */

	public VerifyTrustChainMts7Processor(Mts7CardVerifier verifier, Executor executor) {
		super(executor);
		if (!verifier.isTrustChain()) {
			throw new IllegalArgumentException("Expected a verifier of the trust chain");
		}
		this.verifier = verifier;

		this.revokedCards = verifier.getRevokedCards();

		this.participantPublicKeys = verifier.getParticipantPublicKeys();
		this.trustUnknownRootKeys = verifier.isTrustUnknownRootKeys();
		this.unknownIssuerKeyPolicy = verifier.getUnknownIssuerKeyPolicy();
		this.iccSignatureFactory = verifier.getIccPublicKeyFactory();

		this.cborMapper = verifier.getCborMapper();
		this.mobileTicketBundleParser = verifier.getMobileTicketBundleParser();
		this.enricher = verifier.getEnricher();
		this.thumbprintFactory = verifier.getThumbprintFactory();
	}

	@Override
	protected void process() throws Exception {
		verify(verifier);
	}

}
