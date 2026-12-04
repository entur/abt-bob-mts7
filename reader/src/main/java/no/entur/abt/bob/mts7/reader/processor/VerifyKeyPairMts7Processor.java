package no.entur.abt.bob.mts7.reader.processor;

import java.io.IOException;
import java.util.concurrent.Executor;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKey;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.Mts1Algorithms;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;

/**
 * 
 * Processor for MTS7 card integrity check. This only verifies that the card has the private key, not the key chain.
 * <p>
 * A processor is for one card only.
 * 
 */

public class VerifyKeyPairMts7Processor extends AbstractMts7Processor {

	private static final Logger LOGGER = LoggerFactory.getLogger(VerifyKeyPairMts7Processor.class);

	protected final IccPublicKeyFactory iccSignatureFactory;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final Mts7CardEnricher enricher;

	protected final ThumbprintFactory thumbprintFactory;
	protected final RevokedCards revokedCards;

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
		super(executor);

		this.iccSignatureFactory = factory;

		this.cborMapper = cborMapper;
		this.mobileTicketBundleParser = new MobileTicketBundleParser(cborMapper);
		this.enricher = enricher;
		this.thumbprintFactory = thumbprintFactory;
		this.revokedCards = revokedCards;
	}

	@Override
	protected void process() throws Exception {
		// The card is checked as far as it can be before a problem with the reader is reported, so that a card which is not valid is to blame for that,
		// whatever else it did: the application-related data is read last.

		if (!awaitInput(() -> getDataResponsePayload != null)) {
			// the card was not completely read, but what was read of it may already show that it is not valid
			checkIncomplete(enricher);
			return;
		}

		MobileTicketBundle mobileTicketBundle;
		try {
			mobileTicketBundle = mobileTicketBundleParser.parse(getDataResponsePayload);
		} catch (UnsupportedElementEncodingException e) {
			// valid CBOR, but the signed data cannot be reproduced. Anyone can encode a certificate like that, so the card is to blame, as for
			// any other certificate which cannot be verified
			throw new UnsupportedElementEncodingMts7Exception(e);
		} catch (IOException e) {
			throw new InvalidCardMts7Exception("Unable to parse the Mobile Ticket Bundle", e);
		}

		// The MTB Container has the major version (v) next to the Issuer Signed Ticket Bundle (p), not inside it, so the issuer signature does not
		// protect it: it can be changed or left out without the signature showing it, and must be checked on its own.
		VerifyKeyPairMts7CardFactory.checkMajorVersion(mobileTicketBundle);

		IssuerSignatureProtectedHeader header = mobileTicketBundle.getIssuerSignatureProtectedHeader();
		if (header == null) {
			throw new InvalidCardMts7Exception("Missing Issuer Signature Protected Header");
		}

		// MTS1 requires alg, the algorithm of the issuer signature, and has two. Checked before anything else in the header, so that a card which is
		// not as in the specification is to blame, whatever happens with the issuer key in the verifier.
		if (!Mts1Algorithms.isIssuerSignatureAlgorithm(header.getAlg())) {
			throw new InvalidCardMts7Exception(
					"Issuer signature algorithm " + header.getAlg() + " is not " + Mts1Algorithms.ES256 + " or " + Mts1Algorithms.RS256);
		}

		// note here what kind of algorithm the card uses: EC and RSA do not encode the input to the internal authenticate function in the same way. It
		// follows from the type of the public key of the card, not from alg in the header, which is the algorithm of the issuer signature.

		setIccKeyAlgorithm(Mts1Algorithms.getTokenAlgorithm(header.getTpk()));

		IccPublicKey iccPublicKey;
		iccPublicKey = iccSignatureFactory.create(header);

		// from the same token public key as the public key of the card, which could be created, so a problem here is expected to be with the verifier
		byte[] thumbprint = thumbprintFactory.create(header);
		updateResult(card -> card.setThumbprint(thumbprint));
		VerifyMts7CardFactory.checkNotRevoked(revokedCards, thumbprint);
		updateResult(card -> VerifyMts7CardFactory.setCertificate(card, header));

		LOGGER.info("Processed 'get (next) data' response");

		// most of the waiting is here
		if (!awaitInput(this::isInternalAuthenticateAvailable)) {
			checkIncomplete(enricher);
			return;
		}

		// the command and the response of the same call
		InternalAuthenticate input = internalAuthenticate;
		byte[] commandPayload = input.command;
		byte[] responsePayload = input.response;

		checkChallenge(commandPayload);

		if (LOGGER.isDebugEnabled()) {
			LOGGER.debug(ByteArrayHexStringConverter.toHexString(responsePayload));
		}

		// process signature - the only time-critical part of the logic here
		iccPublicKey.verify(commandPayload, responsePayload);
		LOGGER.info("Verified ICC private key");

		if (!enrich(enricher)) {
			return;
		}

		LOGGER.info("Processed 'select application' response");

		// the application identifier is not signed, so its participant identifier must be the issuer of the certificate
		updateResult(card -> VerifyMts7CardFactory.checkParticipantIdentifier(card, header));

		// last, as the card has passed all of the checks
		updateResult(card -> card.setVerifiedPrivateKeyPresent(true));

		LOGGER.info("Processed 'internal authenticate' response");
	}

}
