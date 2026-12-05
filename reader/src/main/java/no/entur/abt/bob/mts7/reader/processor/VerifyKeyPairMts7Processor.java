package no.entur.abt.bob.mts7.reader.processor;

import java.util.concurrent.Executor;


import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;

/**
 * 
 * Processor for MTS7 card integrity check. This only verifies that the card has the private key, not the key chain.
 * <p>
 * A processor is for one card only.
 * 
 */

public class VerifyKeyPairMts7Processor extends AbstractMts7Processor {

	protected final IccPublicKeyFactory iccSignatureFactory;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final Mts7CardEnricher enricher;

	protected final ThumbprintFactory thumbprintFactory;
	protected final RevokedCards revokedCards;
	protected final Mts7CardVerifier verifier;

	public VerifyKeyPairMts7Processor(IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory,
			Executor executor) {
		this(factory, enricher, cborMapper, thumbprintFactory, executor, null);
	}

	/**
	 * Constructor.
	 *
	 * @param factory           factory for the public key of the card
	 * @param enricher          card enricher
	 * @param cborMapper        CBOR mapper
	 * @param thumbprintFactory thumbprint factory
	 * @param executor          executor for the processor
	 * @param revokedCards      the cards which are revoked, or null if no card is
	 */

	public VerifyKeyPairMts7Processor(IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory,
			Executor executor, RevokedCards revokedCards) {
		this(Mts7CardVerifier.keyPairOnly(factory, enricher, cborMapper, thumbprintFactory, revokedCards), executor);
	}

	/**
	 * Constructor.
	 *
	 * @param verifier the checks which the card is taken through, which verify the key pair only; shared by the processors of a factory
	 * @param executor executor for the processor
	 */

	public VerifyKeyPairMts7Processor(Mts7CardVerifier verifier, Executor executor) {
		super(executor);
		if (verifier.isTrustChain()) {
			throw new IllegalArgumentException("Expected a verifier of the key pair only");
		}
		this.verifier = verifier;

		this.iccSignatureFactory = verifier.getIccPublicKeyFactory();

		this.cborMapper = verifier.getCborMapper();
		this.mobileTicketBundleParser = verifier.getMobileTicketBundleParser();
		this.enricher = verifier.getEnricher();
		this.thumbprintFactory = verifier.getThumbprintFactory();
		this.revokedCards = verifier.getRevokedCards();
	}

	@Override
	protected void process() throws Exception {
		verify(verifier);
	}

}
