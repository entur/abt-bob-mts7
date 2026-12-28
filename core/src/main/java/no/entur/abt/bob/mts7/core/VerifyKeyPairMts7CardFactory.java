package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.api.Mts7Card;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIccKeyException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.core.exception.ValidityPeriodInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * 
 * Verify key (not trust chain).
 * <p>
 * Instances are thread safe, so a single instance should be shared by all threads.
 * 
 */

public class VerifyKeyPairMts7CardFactory {

	// without state, so one is shared
	private static final Mts7ApduPayloadsFactory PAYLOADS_FACTORY = new Mts7ApduPayloadsFactory();

	protected final IccPublicKeyFactory iccPublicKeyFactory;

	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final ThumbprintFactory thumbprintFactory;
	protected final RevokedCards revokedCards;
	protected final Mts7CardVerifier verifier;

	public VerifyKeyPairMts7CardFactory() throws NoSuchAlgorithmException {
		this((Provider) null);
	}

	/**
	 * Constructor.
	 *
	 * @param provider security provider (for signatures and digests), or null for the default
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyKeyPairMts7CardFactory(Provider provider) throws NoSuchAlgorithmException {
		this(provider, null);
	}

	/**
	 * Constructor.
	 *
	 * @param provider     security provider (for signatures and digests), or null for the default
	 * @param revokedCards the cards which are revoked, or null if no card is. A card which is revoked is rejected with
	 *                     {@linkplain RevokedCardInvalidCardMts7Exception}. The certificate of the card is not verified here, so the token identifier which
	 *                     is checked is the one which the card states, and has the private key for.
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyKeyPairMts7CardFactory(Provider provider, RevokedCards revokedCards) throws NoSuchAlgorithmException {
		this(new IccPublicKeyFactory(provider), new Mts7CardEnricher(), new CBORMapper(), new ThumbprintFactory(provider), revokedCards);
	}

	/**
	 * Constructor for sharing the helpers with other factories. All of the helpers must be thread safe.
	 *
	 * @param iccPublicKeyFactory factory for the public key of the card
	 * @param enricher            card enricher
	 * @param cborMapper          CBOR mapper
	 * @param thumbprintFactory   thumbprint factory
	 */

	public VerifyKeyPairMts7CardFactory(IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory) {
		this(iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory, null);
	}

	/**
	 * Constructor for sharing the helpers with other factories. All of the helpers must be thread safe.
	 *
	 * @param iccPublicKeyFactory factory for the public key of the card
	 * @param enricher            card enricher
	 * @param cborMapper          CBOR mapper
	 * @param thumbprintFactory   thumbprint factory
	 * @param revokedCards        the cards which are revoked, or null if no card is
	 */

	public VerifyKeyPairMts7CardFactory(IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, RevokedCards revokedCards) {
		this.iccPublicKeyFactory = iccPublicKeyFactory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.mobileTicketBundleParser = new MobileTicketBundleParser(cborMapper);
		this.thumbprintFactory = thumbprintFactory;
		this.revokedCards = revokedCards;
		this.verifier = Mts7CardVerifier.keyPairOnly(iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory, revokedCards);
	}

	/**
	 * @return the checks which this factory takes a card through, which can be shared with processors
	 */

	public Mts7CardVerifier getVerifier() {
		return verifier;
	}

	/**
	 * Verify a card from the exchanges with it, as a reader recorded them, for example on a device which sent them to a backend: the payloads are sorted
	 * out with {@linkplain Mts7ApduPayloadsFactory}, and verified with {@linkplain #create(Mts7ApduPayloads)}.
	 * <p>
	 * The exchanges are verified as they are: that the signature of the card is of the challenge which is in them. Whether the challenge was made for this
	 * read (random, and not used before) is up to the reader, and cannot be seen here: exchanges which were recorded verify again, so only accept them from
	 * a reader which is trusted, or check the challenge against one which was handed to the reader (see <code>docs/TRUST_CHAIN.md</code>).
	 *
	 * @param exchanges the commands which were sent to the card, and its responses
	 * @return the verified card
	 * @throws InvalidCardMts7Exception if the card is not valid (a problem on the card side)
	 * @throws ReaderMts7Exception      if the exchanges are not as a reader following MTS7 sends them, or incomplete (a problem with the reader)
	 * @throws VerifierMts7Exception    if the card could not be verified because of a problem with the verifier
	 */

	public Mts7Card create(Mts7ApduExchanges exchanges) throws InvalidCardMts7Exception, ReaderMts7Exception, VerifierMts7Exception {
		return create(PAYLOADS_FACTORY.createCard(exchanges));
	}

	/**
	 * Verify that the card has the private key for the public key in its certificate.
	 *
	 * @param card the payloads read from the card
	 * @return the verified card
	 * @throws KeyPairInvalidCardMts7Exception            if the card did not prove that it has the private key (a problem on the card side)
	 * @throws NonCompliantIccKeyInvalidCardMts7Exception if the public key of the card in its certificate is missing or not valid (a problem on the card side)
	 * @throws RevokedCardInvalidCardMts7Exception        if the card is revoked, as this factory was told (a problem on the card side)
	 * @throws ValidityPeriodInvalidCardMts7Exception     if the certificate of the card has expired, or is not valid yet (a problem on the card side)
	 * @throws UnsupportedElementEncodingMts7Exception    if the elements of the Mobile Ticket Bundle are encoded in a way which cannot be reproduced (a problem
	 *                                                    on the card side)
	 * @throws InvalidCardMts7Exception                   if a response from the card is missing or malformed, including an issuer signature algorithm which is
	 *                                                    missing or not as in MTS1 (a problem on the card side). This is also the superclass of the card-side
	 *                                                    exceptions above, so catch it for any problem on the card side.
	 * @throws UnableToConstructIccKeyException           if the public key of the card is as MTS7 specifies it, but the security provider does not accept it (a
	 *                                                    problem with the verifier)
	 * @throws NoSuchAlgorithmMts7Exception               if the signature algorithm of the card is not available from the security provider (a problem with the
	 *                                                    verifier)
	 * @throws UnableToConstructThumbprintKeyException    if the thumbprint of the public key of the card could not be created, although the key could (a
	 *                                                    problem with the verifier)
	 * @throws VerifierMts7Exception                      if the card could not be verified because of a problem with the verifier. This is also the superclass
	 *                                                    of the verifier exceptions above, so catch it for any problem with the verifier.
	 * @throws ReaderMts7Exception                        if the input is incomplete or malformed, as it was not read as MTS7 specifies (a problem with the
	 *                                                    reader)
	 */

	public Mts7Card create(Mts7ApduPayloads card) throws InvalidCardMts7Exception, ReaderMts7Exception, VerifierMts7Exception {
		// the checks, and their order, are those of the verifier, which the processors take a card through too
		return verifier.verify(card);
	}

	/**
	 * Check the major version (v) of a Mobile Ticket Bundle, which must be the one which this library verifies (MTS1 section 2.6).
	 * <p>
	 * The MTB Container is a map with two entries: the major version (v), and the Issuer Signed Ticket Bundle (p). The issuer signature is the last element
	 * of p, and covers the other elements of p. So the major version is not protected by the issuer signature: whoever has the MTB can change it, or leave
	 * it out, and the issuer signature still verifies. It is therefore checked on its own, for every card. The MTB comes from the card, so the card is to
	 * blame.
	 *
	 * @param mobileTicketBundle the Mobile Ticket Bundle of the card
	 * @throws InvalidCardMts7Exception if the major version is missing, or another one (a problem on the card side)
	 */

	public static void checkMajorVersion(MobileTicketBundle mobileTicketBundle) throws InvalidCardMts7Exception {
		String majorVersion = mobileTicketBundle.getMajorVersion();
		if (majorVersion == null) {
			throw new InvalidCardMts7Exception("Missing major version (v) of the Mobile Ticket Bundle");
		}
		if (!MobileTicketBundle.MAJOR_VERSION.equals(majorVersion)) {
			throw new InvalidCardMts7Exception(
					"Major version " + majorVersion + " of the Mobile Ticket Bundle is not supported: expected " + MobileTicketBundle.MAJOR_VERSION);
		}
	}

}
