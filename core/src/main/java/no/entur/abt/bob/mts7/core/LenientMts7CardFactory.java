package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.api.Mts7Card;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
import no.entur.abt.bob.mts7.core.pki.IccPublicKey;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * 
 * Extracts as much info as possible from a card, also if some of it is missing: from the exchanges with it, as far as they go, or from its payloads. Does
 * not throw exceptions for what is missing or cannot be made out.
 * <p>
 * This is for the details of a card which is then not verified. The exchanges are sorted out by {@linkplain LenientMts7ApduPayloadsFactory}, which leaves
 * out what it cannot make out, where {@linkplain Mts7ApduPayloadsFactory} rejects exchanges which are not complete or not as MTS7 says.
 *
 * Note that no info can be trusted unless all checks are completed.
 * <p>
 * Instances are thread safe, so a single instance should be shared by all threads.
 */

public class LenientMts7CardFactory {

	private static final Logger LOGGER = LoggerFactory.getLogger(LenientMts7CardFactory.class);

	// without state, so one is shared
	private static final LenientMts7ApduPayloadsFactory PAYLOADS_FACTORY = new LenientMts7ApduPayloadsFactory();

	protected final IccPublicKeyFactory iccPublicKeyFactory;

	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final ThumbprintFactory thumbprintFactory;

	public LenientMts7CardFactory() throws NoSuchAlgorithmException {
		this((Provider) null);
	}

	/**
	 * Constructor.
	 *
	 * @param provider security provider (for signatures and digests), or null for the default
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public LenientMts7CardFactory(Provider provider) throws NoSuchAlgorithmException {
		this(new IccPublicKeyFactory(provider), new Mts7CardEnricher(), new CBORMapper(), new ThumbprintFactory(provider));
	}

	/**
	 * Constructor for sharing the helpers with other factories. All of the helpers must be thread safe.
	 *
	 * @param iccPublicKeyFactory factory for the public key of the card
	 * @param enricher            card enricher
	 * @param cborMapper          CBOR mapper
	 * @param thumbprintFactory   thumbprint factory
	 */

	public LenientMts7CardFactory(IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory) {
		this.iccPublicKeyFactory = iccPublicKeyFactory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.mobileTicketBundleParser = new MobileTicketBundleParser(cborMapper);
		this.thumbprintFactory = thumbprintFactory;
	}

	/**
	 * Extract what there is of a card from the exchanges with it, also if the card was not completely read, or not read as MTS7 says: the payloads are
	 * sorted out with {@linkplain LenientMts7ApduPayloadsFactory}.
	 *
	 * @param exchanges the commands which were sent to the card, and its responses, as far as they go
	 * @return the card, which is not verified unless its signature of the challenge is there, and valid
	 * @throws KeyPairInvalidCardMts7Exception as {@linkplain #create(Mts7ApduPayloads)}
	 */

	public Mts7Card create(Mts7ApduExchanges exchanges) throws KeyPairInvalidCardMts7Exception {
		return create(PAYLOADS_FACTORY.createCard(exchanges));
	}

	public Mts7Card create(Mts7ApduPayloads card) throws KeyPairInvalidCardMts7Exception {
		Mts7Card result = new Mts7Card();
		try {
			if (card.hasSelectApplicationOutput() || card.hasApplicationRelatedDataOutput()) {
				try {
					enricher.enrich(result, card.getSelectApplicationOutput(), card.getApplicationRelatedDataOutput());
				} catch (InvalidCardMts7Exception | InsufficientCardCommandsException e) {
					// lenient: carry on with the rest of the card
					LOGGER.info("Unable to enrich the card with the select application response", e);
				}
			}

			IccPublicKey iccPublicKey = null;

			if (card.hasGetDataOutput()) {

				MobileTicketBundle mobileTicketBundle = mobileTicketBundleParser.parse(card.getGetDataOutput());

				IssuerSignatureProtectedHeader header = mobileTicketBundle.getIssuerSignatureProtectedHeader();
				if (header != null) {
					try {
						VerifyMts7CardFactory.setCertificate(result, header);
					} catch (InvalidCardMts7Exception e) {
						LOGGER.info("Unable to read the validity period of the certificate", e);
					}

					try {
						iccPublicKey = iccPublicKeyFactory.create(header);
					} catch (InvalidCardMts7Exception | VerifierMts7Exception e) {
						LOGGER.info("Unable to create ICC public key", e);
					}

					try {
						result.setThumbprint(thumbprintFactory.create(header));
					} catch (NonCompliantIccKeyInvalidCardMts7Exception | UnableToConstructThumbprintKeyException e) {
						LOGGER.info("Unable to construct thumbprint", e);
					}
				}
			}

			boolean verified = false;
			if (iccPublicKey != null && card.hasInternalAuthenticateOutput()) {
				try {
					iccPublicKey.verify(card.getInternalAuthenticateInput(), card.getInternalAuthenticateOutput());
					verified = true;
				} catch (InvalidCardMts7Exception e) {
					LOGGER.info("Unable to verify ICC private key", e);
				}
			} else {
				LOGGER.info("Unable to verify ICC private key");
			}
			result.setVerifiedPrivateKeyPresent(verified);
		} catch (Exception e) {
			LOGGER.info("Problem processing files", e);
		}

		return result;
	}

}
