package no.entur.abt.bob.mts7.core;

import java.io.IOException;
import java.time.Instant;
import java.util.Objects;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKey;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyBuilder;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.IssuerPublicKey;
import no.entur.abt.bob.mts7.core.pki.Mts1Algorithms;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;

/**
 * The checks of a card, in the one place where they are, for the card factories and the processors alike.
 * <p>
 * A card is verified in three steps, each from one response of the card, and in this order:
 * <ol>
 * <li>its certificate, from the Mobile Ticket Bundle: {@linkplain #parse(byte[])}, then {@linkplain #verify(CardCertificate)}, and
 * {@linkplain VerifiedCardCertificate#apply(Mts7Card)} for what the certificate says,</li>
 * <li>its signature of the challenge: {@linkplain #verifyPrivateKey(VerifiedCardCertificate, byte[], byte[])},</li>
 * <li>its application-related data: {@linkplain #complete(Mts7Card, VerifiedCardCertificate, byte[], byte[])}, after which the card is verified.</li>
 * </ol>
 * The order decides who is to blame for a card with more than one thing wrong with it, so whoever takes a card through the steps keeps it. The last step
 * refuses a card whose signature is not verified, so that leaving the second step out does not verify a card. The steps do not
 * wait for anything and have no threads: a card factory takes a card which is read through them at once ({@linkplain #verify(Mts7ApduPayloads)}), and a
 * processor takes each step when the response for it arrives from the card, while the card is on the reader.
 * <p>
 * What is not in the steps is what to do when a response is missing, as only the one who reads the card knows why: the card was not read to the end, or the
 * reader did not send a command. The card is then checked as far as it can be ({@linkplain #checkIncomplete(byte[], byte[], boolean)}) before the reader
 * is blamed.
 * <p>
 * There are two kinds: one which verifies the trust chain of the card, with the keys of the issuers, and one which verifies the key pair only, and takes the
 * public key of the card from its certificate as it is. They differ in the second half of the first step, and nowhere else.
 * <p>
 * Instances are thread safe, if their helpers are, so a single instance is shared by all threads.
 */

public class Mts7CardVerifier {

	protected final IccPublicKeyFactory iccPublicKeyFactory;
	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final ThumbprintFactory thumbprintFactory;
	protected final RevokedCards revokedCards;

	// whether the trust chain is verified; if not, the three below are not used
	protected final boolean trustChain;
	protected final ParticipantPublicKeys participantPublicKeys;
	protected final boolean trustUnknownRootKeys;
	protected final UnknownIssuerKeyPolicy unknownIssuerKeyPolicy;

	/**
	 * A verifier of the key pair only: that the card has the private key for the public key in its certificate. Who issued the certificate is not verified.
	 *
	 * @param iccPublicKeyFactory factory for the public key of the card
	 * @param enricher            card enricher
	 * @param cborMapper          CBOR mapper
	 * @param thumbprintFactory   thumbprint factory
	 * @param revokedCards        the cards which are revoked, or {@linkplain RevokedCards#notChecked()}
	 * @return the verifier
	 */

	public static Mts7CardVerifier keyPairOnly(IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, RevokedCards revokedCards) {
		return new Mts7CardVerifier(false, null, false, null, iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory, revokedCards);
	}

	/**
	 * A verifier of the trust chain of the card, and of its key pair.
	 *
	 * @param participantPublicKeys  the keys of the issuers
	 * @param trustUnknownRootKeys   whether a card whose issuer key is not among the keys is accepted, if it proves that it has the private key
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the keys
	 * @param iccPublicKeyFactory    factory for the public key of the card
	 * @param enricher               card enricher
	 * @param cborMapper             CBOR mapper
	 * @param thumbprintFactory      thumbprint factory
	 * @param revokedCards           the cards which are revoked, or {@linkplain RevokedCards#notChecked()}
	 * @return the verifier
	 */

	public static Mts7CardVerifier trustChain(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, RevokedCards revokedCards) {
		return new Mts7CardVerifier(true, participantPublicKeys, trustUnknownRootKeys, Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy"),
				iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory, revokedCards);
	}

	protected Mts7CardVerifier(boolean trustChain, ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, RevokedCards revokedCards) {
		this.trustChain = trustChain;
		this.participantPublicKeys = participantPublicKeys;
		this.trustUnknownRootKeys = trustUnknownRootKeys;
		this.unknownIssuerKeyPolicy = unknownIssuerKeyPolicy;
		this.iccPublicKeyFactory = iccPublicKeyFactory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.mobileTicketBundleParser = new MobileTicketBundleParser(cborMapper);
		this.thumbprintFactory = thumbprintFactory;
		// not null for no check: that is to be a choice
		this.revokedCards = Objects.requireNonNull(revokedCards, "Expected the revoked cards, or RevokedCards.notChecked()");
	}

	// step 1: the certificate

	/**
	 * Read the certificate of a card, and check that it is as specified, as far as that can be told without a key: it is a Mobile Ticket Bundle of the major
	 * version which this library verifies, with an Issuer Signature Protected Header which names an algorithm of MTS1.
	 * <p>
	 * After this, the {@linkplain CardCertificate#getTokenAlgorithm() algorithm of the card} is known, so a reader can go on with the challenge while the
	 * certificate is verified.
	 *
	 * @param mobileTicketBundle the Mobile Ticket Bundle of the card
	 * @return the certificate, which is not verified
	 * @throws UnsupportedElementEncodingMts7Exception if the elements of the Mobile Ticket Bundle are encoded in a way which cannot be reproduced (a problem
	 *                                                 on the card side)
	 * @throws InvalidCardMts7Exception                if the certificate is not as specified (a problem on the card side)
	 */

	public CardCertificate parse(byte[] mobileTicketBundle) throws InvalidCardMts7Exception {
		MobileTicketBundle bundle;
		try {
			bundle = mobileTicketBundleParser.parse(mobileTicketBundle);
		} catch (UnsupportedElementEncodingException e) {
			// valid CBOR, but the signed data cannot be reproduced. Anyone can encode a certificate like that, so the card is to blame, as for
			// any other certificate which cannot be verified
			throw new UnsupportedElementEncodingMts7Exception(e);
		} catch (IOException e) {
			throw new InvalidCardMts7Exception("Unable to parse the Mobile Ticket Bundle", e);
		}

		// The MTB Container has the major version (v) next to the Issuer Signed Ticket Bundle (p), not inside it, so the issuer signature does not
		// protect it: it can be changed or left out without the signature showing it, and must be checked on its own.
		VerifyKeyPairMts7CardFactory.checkMajorVersion(bundle);

		IssuerSignatureProtectedHeader header = bundle.getIssuerSignatureProtectedHeader();
		if (header == null) {
			throw new InvalidCardMts7Exception("Missing Issuer Signature Protected Header");
		}

		// MTS1 requires alg, the algorithm of the issuer signature, and has two. Checked before anything else in the header, so that a card which is
		// not as in the specification is to blame, whatever happens with the issuer key in the verifier.
		if (!Mts1Algorithms.isIssuerSignatureAlgorithm(header.getAlg())) {
			throw new InvalidCardMts7Exception(
					"Issuer signature algorithm " + header.getAlg() + " is not " + Mts1Algorithms.ES256 + " or " + Mts1Algorithms.RS256);
		}
		return new CardCertificate(bundle, header);
	}

	/**
	 * Verify the certificate of a card: get the public key of the card from it, with the issuer signature verified (door 2) if this verifier verifies the
	 * trust chain, and check that the card is not revoked.
	 * <p>
	 * MTS7 card verification requires <code>iid</code> to be a numeric participant identifier (matching the 2-byte participant identifier in the application
	 * identifier); non-numeric values, including <code>@</code>-prefixed MTS1 issuer identifiers, are rejected with {@linkplain InvalidCardMts7Exception}.
	 *
	 * @param certificate the certificate of the card
	 * @return the verified certificate, with the public key of the card
	 * @throws InvalidCardMts7Exception if the certificate is not valid, not from a known issuer, or of a revoked card (a problem on the card side)
	 * @throws VerifierMts7Exception    if the certificate could not be verified because of a problem with the verifier
	 */

	public VerifiedCardCertificate verify(CardCertificate certificate) throws InvalidCardMts7Exception, VerifierMts7Exception {
		IssuerSignatureProtectedHeader header = certificate.getHeader();

		IccPublicKey iccPublicKey;
		boolean trustChainVerified = false;
		if (!trustChain) {
			// the public key of the card from the certificate as it is
			iccPublicKey = iccPublicKeyFactory.create(header);
		} else {
			long iid;
			try {
				iid = Long.parseLong(header.getIid());
			} catch (NumberFormatException e) {
				throw new InvalidCardMts7Exception("Invalid issuer id " + header.getIid(), e);
			}

			IssuerPublicKey issuerPublicKey = participantPublicKeys.getIssuerPublicKey(iid, header.getKid());
			if (issuerPublicKey != null) {
				MobileTicketBundle mobileTicketBundle = certificate.getMobileTicketBundle();

				IccPublicKeyBuilder iccPublicKeyBuilder = new IccPublicKeyBuilder(iccPublicKeyFactory);
				iccPublicKeyBuilder.withEncodedSignedData(mobileTicketBundle.getSignedData());
				iccPublicKeyBuilder.withSignature(mobileTicketBundle.getSignature());
				iccPublicKeyBuilder.withIssuerSignatureProtectedHeader(header);
				iccPublicKeyBuilder.withIssuerPublicKey(issuerPublicKey);

				iccPublicKey = iccPublicKeyBuilder.build();
				trustChainVerified = true;
			} else if (participantPublicKeys.hasIssuerPublicKey(iid, header.getKid())) {
				// a key which is known, but which we cannot use, is not an unknown key, and not the fault of the card
				throw new UnableToConstructIssuerKeyException("Issuer public key " + header.getKid() + " of participant " + iid + " is not supported");
			} else if (trustUnknownRootKeys) {
				// The issuer key is unknown, so the issuer signature of the card certificate (door 2) cannot be checked. Take the public key of
				// the card from the certificate as it is, and only check that the card has the private key for it (door 3), as a verifier of the
				// key pair only does. This does not say who issued the card, so the trust chain stays not verified.
				iccPublicKey = iccPublicKeyFactory.create(header);
			} else if (unknownIssuerKeyPolicy.isCardToBlame(iid, header.getKid(), participantPublicKeys, Instant.now())) {
				throw new UnknownIssuerKeyInvalidCardMts7Exception(iid, header.getKid());
			} else {
				// our keys may be out of date
				throw new OutdatedIssuerKeysException(iid, header.getKid());
			}
		}

		// from the same token public key as the public key of the card, which could be created, so a problem here is expected to be with the verifier
		byte[] thumbprint = thumbprintFactory.create(header);
		VerifyMts7CardFactory.checkNotRevoked(revokedCards, thumbprint);

		return new VerifiedCardCertificate(header, iccPublicKey, thumbprint, trustChainVerified);
	}

	// step 2: the signature of the card

	/**
	 * Door 3: check that the card has the private key, from its signature of the challenge. The challenge is checked before the response of the card to it,
	 * as a card may well reject another challenge.
	 *
	 * @param certificate the verified certificate of the card
	 * @param challenge   the challenge which was sent to the card
	 * @param signature   the response of the card
	 * @throws MalformedCardCommandException if the challenge is not a SHA-256 hash (MTS7 section 4.1.4) (a problem with the reader)
	 * @throws InvalidCardMts7Exception      if the card did not prove that it has the private key (a problem on the card side)
	 * @throws VerifierMts7Exception         if the signature could not be verified because of a problem with the verifier
	 */

	public void verifyPrivateKey(VerifiedCardCertificate certificate, byte[] challenge, byte[] signature)
			throws InvalidCardMts7Exception, MalformedCardCommandException, VerifierMts7Exception {
		if (challenge == null || challenge.length != Mts7ApduPayloadsFactory.CHALLENGE_LENGTH) {
			throw new MalformedCardCommandException("Challenge for internal authenticate of " + (challenge == null ? 0 : challenge.length) + " bytes, not "
					+ Mts7ApduPayloadsFactory.CHALLENGE_LENGTH);
		}
		certificate.getIccPublicKey().verify(challenge, signature);
		certificate.setPrivateKeyVerified();
	}

	// step 3: the application-related data

	/**
	 * Enrich the card with its application-related data, from the select application response or from GET DATA of it, and check it against the certificate
	 * (see {@linkplain VerifyMts7CardFactory#checkParticipantIdentifier(Mts7Card, IssuerSignatureProtectedHeader)}). This is the last step: the card is
	 * verified after it.
	 *
	 * @param card                      the card
	 * @param certificate               the verified certificate of the card
	 * @param selectApplicationResponse the select application response, or null
	 * @param applicationRelatedData    the response to GET DATA of the application-related data, or null
	 * @throws InvalidCardMts7Exception          if the application-related data is malformed, or not of the issuer of the certificate (a problem on the
	 *                                           card side)
	 * @throws InsufficientCardCommandsException if the reader did not retrieve the application-related data (a problem with the reader)
	 * @throws IllegalStateException             if the signature of the card is not verified with this certificate: the second step was left out
	 */

	public void complete(Mts7Card card, VerifiedCardCertificate certificate, byte[] selectApplicationResponse, byte[] applicationRelatedData)
			throws InvalidCardMts7Exception, InsufficientCardCommandsException {
		// before anything is noted on the card
		checkPrivateKeyVerified(certificate);

		enricher.enrich(card, selectApplicationResponse, applicationRelatedData);

		complete(card, certificate);
	}

	/**
	 * The last step, for a card which is already enriched with its application-related data: check it against the certificate (see
	 * {@linkplain VerifyMts7CardFactory#checkParticipantIdentifier(Mts7Card, IssuerSignatureProtectedHeader)}), after which the card is verified.
	 *
	 * @param card        the card, which has been enriched with its application-related data
	 * @param certificate the verified certificate of the card, which is noted on the card (again) here
	 * @throws InvalidCardMts7Exception if the application-related data is not of the issuer of the certificate, or the certificate cannot be noted on the
	 *                                  card (a problem on the card side)
	 * @throws IllegalStateException    if the signature of the card is not verified with this certificate: the second step was left out
	 */

	public void complete(Mts7Card card, VerifiedCardCertificate certificate) throws InvalidCardMts7Exception {
		checkPrivateKeyVerified(certificate);

		// The card is the card of this certificate, whatever was noted on it before: the signature is verified with this certificate, so it is what
		// this certificate says which is verified. Usually the certificate was noted on the card already, in the first step.
		certificate.apply(card);

		finish(card, certificate);
	}

	private void finish(Mts7Card card, VerifiedCardCertificate certificate) throws InvalidCardMts7Exception {
		// the application identifier is not signed, so its participant identifier must be the issuer of the certificate
		VerifyMts7CardFactory.checkParticipantIdentifier(card, certificate.getHeader());

		// last, as the card has passed all of the checks
		card.setVerifiedPrivateKeyPresent(true);
	}

	private static void checkPrivateKeyVerified(VerifiedCardCertificate certificate) {
		if (!certificate.isPrivateKeyVerified()) {
			// the steps were not taken in order, which would have a card verified which has not proved that it has the private key
			throw new IllegalStateException("The signature of the card is not verified");
		}
	}

	/**
	 * The card was not completely read. What was read of its application-related data may already show that it is not valid, and then the card is to blame for
	 * that, rather than the reader for not reading the rest (see {@linkplain Mts7CardEnricher#checkIncomplete}).
	 *
	 * @param selectApplicationResponse the select application response, or null
	 * @param applicationRelatedData    the response to GET DATA of the application-related data, or null
	 * @param getDataMayFollow          whether GET DATA of the application-related data may still follow: the reader sends it, if it does, before GET (NEXT)
	 *                                  DATA of the MTB
	 * @throws InvalidCardMts7Exception if what was read shows that the card is not valid (a problem on the card side)
	 */

	public void checkIncomplete(byte[] selectApplicationResponse, byte[] applicationRelatedData, boolean getDataMayFollow) throws InvalidCardMts7Exception {
		enricher.checkIncomplete(selectApplicationResponse, applicationRelatedData, getDataMayFollow);
	}

	// all of the steps, for a card which is read

	/**
	 * Verify a card from its payloads, when all of it is read. The card is checked as far as it can be before a problem with the reader is reported, so that
	 * a card which is not valid is to blame for that, whatever else it did: the certificate needs the MTB, door 3 also the signature, and the
	 * application-related data is read last.
	 *
	 * @param card the payloads read from the card
	 * @return the verified card
	 * @throws InvalidCardMts7Exception if the card is not valid (a problem on the card side)
	 * @throws ReaderMts7Exception      if the input is incomplete or malformed, as it was not read as MTS7 specifies (a problem with the reader)
	 * @throws VerifierMts7Exception    if the card could not be verified because of a problem with the verifier
	 */

	public Mts7Card verify(Mts7ApduPayloads card) throws InvalidCardMts7Exception, ReaderMts7Exception, VerifierMts7Exception {
		Mts7Card result = new Mts7Card();

		// what is missing was not read, which is not the fault of the card, unless what was read already shows that the card is not valid
		if (!card.hasGetDataOutput()) {
			checkIncomplete(card);
			throw missing(null);
		}

		VerifiedCardCertificate certificate = verify(parse(card.getGetDataOutput()));
		certificate.apply(result);

		if (!card.hasInternalAuthenticateOutput()) {
			checkIncomplete(card);
			// why the signature is missing, not any other response
			throw missing(card.getInternalAuthenticateProblem());
		}
		verifyPrivateKey(certificate, card.getInternalAuthenticateInput(), card.getInternalAuthenticateOutput());

		try {
			enricher.enrich(result, card.getSelectApplicationOutput(), card.getApplicationRelatedDataOutput());
		} catch (InsufficientCardCommandsException e) {
			// why it is missing, if known: from the select application response first, as GET DATA of it is only needed if it is not there
			if (card.hasSelectApplicationProblem()) {
				throw card.getSelectApplicationProblem();
			}
			throw card.hasApplicationRelatedDataProblem() ? card.getApplicationRelatedDataProblem() : e;
		}
		finish(result, certificate);
		return result;
	}

	private void checkIncomplete(Mts7ApduPayloads card) throws InvalidCardMts7Exception {
		// the reader sends GET DATA of the application-related data, if it does, before GET (NEXT) DATA of the MTB
		checkIncomplete(card.getSelectApplicationOutput(), card.getApplicationRelatedDataOutput(), !card.hasGetDataOutput());
	}

	/**
	 * @param problem the problem with the reader because of which the response is missing, or null if it is not known
	 * @return the problem, or {@linkplain MissingCardCommandsException} if it is not known
	 */

	private static ReaderMts7Exception missing(ReaderMts7Exception problem) {
		if (problem != null) {
			return problem;
		}
		return new MissingCardCommandsException("Missing response from the card");
	}

	/**
	 * @return whether this verifier verifies the trust chain of a card, and not its key pair only
	 */

	public boolean isTrustChain() {
		return trustChain;
	}

	public ParticipantPublicKeys getParticipantPublicKeys() {
		return participantPublicKeys;
	}

	public boolean isTrustUnknownRootKeys() {
		return trustUnknownRootKeys;
	}

	public UnknownIssuerKeyPolicy getUnknownIssuerKeyPolicy() {
		return unknownIssuerKeyPolicy;
	}

	public IccPublicKeyFactory getIccPublicKeyFactory() {
		return iccPublicKeyFactory;
	}

	public Mts7CardEnricher getEnricher() {
		return enricher;
	}

	public CBORMapper getCborMapper() {
		return cborMapper;
	}

	public MobileTicketBundleParser getMobileTicketBundleParser() {
		return mobileTicketBundleParser;
	}

	public ThumbprintFactory getThumbprintFactory() {
		return thumbprintFactory;
	}

	public RevokedCards getRevokedCards() {
		return revokedCards;
	}

}
