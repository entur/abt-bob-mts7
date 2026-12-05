package no.entur.abt.bob.mts7.core;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.Mts7Card;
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

/**
 * 
 * Extracts as much info as possible from the payloads of a card, also if some of them are missing. Does not throw exceptions.
 * <p>
 * The payloads are those which {@linkplain Mts7ApduPayloadsFactory} makes from the exchanges with a card, for the details of a card which is then not verified.
 * That factory rejects exchanges which are not complete or not as MTS7 says, so for those the caller sets what it has on a {@linkplain Mts7ApduPayloads}
 * itself.
 *
 * Note that no info can be trusted unless all checks are completed.
 * <p>
 * Instances are thread safe, so a single instance should be shared by all threads.
 */

public class LenientMts7CardFactory {

	private static final Logger LOGGER = LoggerFactory.getLogger(LenientMts7CardFactory.class);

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
	 * Extract the details of a card.
	 * <p>
	 * On the card which is returned, {@linkplain Mts7Card#isVerifiedPrivateKeyPresent()} says only that the card signed the challenge with the private key for
	 * the public key which its certificate states. It can be true for a card which {@linkplain VerifyKeyPairMts7CardFactory} rejects, as none of the other
	 * checks are done here: not of the major version, of the algorithm of the issuer signature, of the validity period, of whether the card is revoked, or of
	 * the application-related data against the certificate.
	 *
	 * @param card the payloads of the card, of which any may be missing
	 * @return the card with the details which could be read, never null
	 */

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
