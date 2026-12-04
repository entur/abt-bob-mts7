package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.api.Mts7Card;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.time.Instant;
import java.util.Objects;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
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
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * 
 * Verify key + trust chain.
 * <p>
 * By default, a card whose root key (the public key of its issuer, by <code>iid</code> and <code>kid</code>) is not among the
 * {@linkplain ParticipantPublicKeys} is rejected: the card is to blame, unless no keys are loaded at all, which is a problem with the verifier (see
 * {@linkplain UnknownIssuerKeyPolicy}). With {@linkplain Builder#withTrustUnknownRootKeys(boolean)}, such a card is accepted if it proves that it has the
 * private key (door 3 only, as {@linkplain VerifyKeyPairMts7CardFactory}), and {@linkplain Mts7Card#isVerifiedTrustChain()} is false. A card whose root key
 * is known must still pass both doors.
 * <p>
 * Instances are thread safe, so a single instance should be shared by all threads (this requires that the {@linkplain ParticipantPublicKeys} is shared too).
 * 
 */

public class VerifyMts7CardFactory {

	// without state, so one is shared
	private static final Mts7ApduPayloadsFactory PAYLOADS_FACTORY = new Mts7ApduPayloadsFactory();

	protected final IccPublicKeyFactory iccPublicKeyFactory;

	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final MobileTicketBundleParser mobileTicketBundleParser;
	protected final ThumbprintFactory thumbprintFactory;
	protected final ParticipantPublicKeys participantPublicKeys;
	protected final boolean trustUnknownRootKeys;
	protected final UnknownIssuerKeyPolicy unknownIssuerKeyPolicy;
	protected final RevokedCards revokedCards;

	/**
	 * @return a builder of a factory, for other options than the issuer keys and the provider
	 */

	public static Builder newBuilder() {
		return new Builder();
	}

	/**
	 * Builds a factory. The issuer keys are required. The helpers which are not given are created with the provider; give them to share them with other
	 * factories.
	 */

	public static class Builder {

		private ParticipantPublicKeys participantPublicKeys;
		private Provider provider;
		private boolean trustUnknownRootKeys;
		private UnknownIssuerKeyPolicy unknownIssuerKeyPolicy = UnknownIssuerKeyPolicy.blameCardIfKeysLoaded();
		private IccPublicKeyFactory iccPublicKeyFactory;
		private Mts7CardEnricher enricher;
		private CBORMapper cborMapper;
		private ThumbprintFactory thumbprintFactory;
		private RevokedCards revokedCards;

		private Builder() {
		}

		/**
		 * @param participantPublicKeys issuer keys, shared with other factories and threads
		 * @return this builder
		 */

		public Builder withParticipantPublicKeys(ParticipantPublicKeys participantPublicKeys) {
			this.participantPublicKeys = participantPublicKeys;
			return this;
		}

		/**
		 * @param provider security provider (for signatures and digests) of the helpers which are not given, or null for the default
		 * @return this builder
		 */

		public Builder withProvider(Provider provider) {
			this.provider = provider;
			return this;
		}

		/**
		 * @param trustUnknownRootKeys whether to accept a card whose root key is not among the issuer keys, if it proves that it has the private key (by
		 *                             default not)
		 * @return this builder
		 */

		public Builder withTrustUnknownRootKeys(boolean trustUnknownRootKeys) {
			this.trustUnknownRootKeys = trustUnknownRootKeys;
			return this;
		}

		/**
		 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys, unless unknown root keys are trusted (by
		 *                               default the card, unless no keys are loaded at all)
		 * @return this builder
		 */

		public Builder withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy unknownIssuerKeyPolicy) {
			this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
			return this;
		}

		/**
		 * @param iccPublicKeyFactory factory for the public key of the card, which must be thread safe
		 * @return this builder
		 */

		public Builder withIccPublicKeyFactory(IccPublicKeyFactory iccPublicKeyFactory) {
			this.iccPublicKeyFactory = iccPublicKeyFactory;
			return this;
		}

		/**
		 * @param enricher card enricher, which must be thread safe
		 * @return this builder
		 */

		public Builder withEnricher(Mts7CardEnricher enricher) {
			this.enricher = enricher;
			return this;
		}

		/**
		 * @param cborMapper CBOR mapper, which must be thread safe
		 * @return this builder
		 */

		public Builder withCborMapper(CBORMapper cborMapper) {
			this.cborMapper = cborMapper;
			return this;
		}

		/**
		 * @param thumbprintFactory thumbprint factory, which must be thread safe
		 * @return this builder
		 */

		public Builder withThumbprintFactory(ThumbprintFactory thumbprintFactory) {
			this.thumbprintFactory = thumbprintFactory;
			return this;
		}

		/**
		 * @return the factory
		 * @throws NoSuchAlgorithmException if the digest algorithm is not available
		 * @throws IllegalStateException    if no issuer keys were given
		 */

		/**
		 * @param revokedCards the cards which are revoked, and so rejected ({@linkplain RevokedCardInvalidCardMts7Exception}); by default no card is
		 * @return this
		 */

		public Builder withRevokedCards(RevokedCards revokedCards) {
			this.revokedCards = revokedCards;
			return this;
		}

		public VerifyMts7CardFactory build() throws NoSuchAlgorithmException {
			if (participantPublicKeys == null) {
				throw new IllegalStateException("Expected the issuer keys");
			}
			return new VerifyMts7CardFactory(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy,
					iccPublicKeyFactory != null ? iccPublicKeyFactory : new IccPublicKeyFactory(provider), enricher != null ? enricher : new Mts7CardEnricher(),
					cborMapper != null ? cborMapper : new CBORMapper(), thumbprintFactory != null ? thumbprintFactory : new ThumbprintFactory(provider),
					revokedCards);
		}
	}

	/**
	 * Constructor, with the default helpers (see {@linkplain #newBuilder()} for the other options).
	 *
	 * @param participantPublicKeys issuer keys, shared with other factories and threads
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyMts7CardFactory(ParticipantPublicKeys participantPublicKeys) throws NoSuchAlgorithmException {
		this(participantPublicKeys, null);
	}

	/**
	 * Constructor, with the default helpers (see {@linkplain #newBuilder()} for the other options).
	 *
	 * @param participantPublicKeys issuer keys, shared with other factories and threads
	 * @param provider              security provider (for signatures and digests), or null for the default
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyMts7CardFactory(ParticipantPublicKeys participantPublicKeys, Provider provider) throws NoSuchAlgorithmException {
		this(participantPublicKeys, false, UnknownIssuerKeyPolicy.blameCardIfKeysLoaded(), new IccPublicKeyFactory(provider), new Mts7CardEnricher(),
				new CBORMapper(), new ThumbprintFactory(provider));
	}

	/**
	 * Constructor for the builder and for subclasses. All of the helpers must be thread safe.
	 *
	 * @param participantPublicKeys  issuer keys, shared with other factories and threads
	 * @param trustUnknownRootKeys   whether to accept a card whose root key is not among the issuer keys, if it proves that it has the private key
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys (unless trustUnknownRootKeys)
	 * @param iccPublicKeyFactory    factory for the public key of the card
	 * @param enricher               card enricher
	 * @param cborMapper             CBOR mapper
	 * @param thumbprintFactory      thumbprint factory
	 */

	protected VerifyMts7CardFactory(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys, UnknownIssuerKeyPolicy unknownIssuerKeyPolicy,
			IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory) {
		this(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy, iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory, null);
	}

	/**
	 * Constructor for the builder and for subclasses, as the one above, and with the cards which are revoked.
	 *
	 * @param participantPublicKeys  issuer keys, shared with other factories and threads
	 * @param trustUnknownRootKeys   whether to accept a card whose root key is not among the issuer keys, if it proves that it has the private key
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys (unless trustUnknownRootKeys)
	 * @param iccPublicKeyFactory    factory for the public key of the card
	 * @param enricher               card enricher
	 * @param cborMapper             CBOR mapper
	 * @param thumbprintFactory      thumbprint factory
	 * @param revokedCards           the cards which are revoked, or null if no card is
	 */

	protected VerifyMts7CardFactory(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys, UnknownIssuerKeyPolicy unknownIssuerKeyPolicy,
			IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory,
			RevokedCards revokedCards) {
		this.revokedCards = revokedCards;
		this.participantPublicKeys = participantPublicKeys;
		this.trustUnknownRootKeys = trustUnknownRootKeys;
		this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
		this.iccPublicKeyFactory = iccPublicKeyFactory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.mobileTicketBundleParser = new MobileTicketBundleParser(cborMapper);
		this.thumbprintFactory = thumbprintFactory;
	}

	/**
	 * @return whether a card whose root key is not among the issuer keys is accepted, if it proves that it has the private key
	 */

	public boolean isTrustUnknownRootKeys() {
		return trustUnknownRootKeys;
	}

	/**
	 * @return who is to blame for a card whose issuer key is not among the issuer keys
	 */

	public UnknownIssuerKeyPolicy getUnknownIssuerKeyPolicy() {
		return unknownIssuerKeyPolicy;
	}

	/**
	 * @return the factory for the public key of the card, which can be shared with other factories
	 */

	public IccPublicKeyFactory getIccPublicKeyFactory() {
		return iccPublicKeyFactory;
	}

	/**
	 * @return the card enricher, which can be shared with other factories
	 */

	public Mts7CardEnricher getEnricher() {
		return enricher;
	}

	/**
	 * @return the CBOR mapper, which can be shared with other factories
	 */

	public CBORMapper getCborMapper() {
		return cborMapper;
	}

	/**
	 * @return the thumbprint factory, which can be shared with other factories
	 */

	public ThumbprintFactory getThumbprintFactory() {
		return thumbprintFactory;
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
	 * Verify the trust chain of the card, and that the card has the private key for the public key in its certificate. The card is checked as far as it can be
	 * before a problem with the reader is reported, so that a card which is not valid is to blame for that, whatever else it did.
	 *
	 * @param card the payloads read from the card
	 * @return the verified card
	 * @throws UnknownIssuerKeyInvalidCardMts7Exception   if the issuer key of the certificate of the card is unknown (door 2, unless
	 *                                                    <code>trustUnknownRootKeys</code>; a problem on the card side, or the participant metadata is out of
	 *                                                    date)
	 * @throws TrustChainInvalidCardMts7Exception         if the certificate of the card was not signed by a known issuer (door 2): the issuer signature is not
	 *                                                    valid, its algorithm does not match the issuer key, or (as the subclass above) the issuer key is
	 *                                                    unknown (a problem on the card side)
	 * @throws KeyPairInvalidCardMts7Exception            if the card did not prove that it has the private key (door 3; a problem on the card side)
	 * @throws NonCompliantIccKeyInvalidCardMts7Exception if the public key of the card in its certificate is missing or not valid (a problem on the card side)
	 * @throws InvalidCardMts7Exception                   if a response from the card is missing or malformed, including an issuer signature algorithm which is
	 *                                                    missing or not as in MTS1 (a problem on the card side). This is also the superclass of the above, so
	 *                                                    catch it for any problem on the card side.
	 * @throws UnableToConstructIssuerKeyException        if the issuer key of the card is known, but could not be created, is not supported, or is not accepted
	 *                                                    by the security provider (a problem with the verifier)
	 * @throws NoSuchAlgorithmMts7Exception               if a signature algorithm is not available from the security provider (a problem with the verifier)
	 * @throws UnableToConstructThumbprintKeyException    if the thumbprint of the public key of the card could not be created, although the key could (a
	 *                                                    problem with the verifier)
	 * @throws UnsupportedElementEncodingMts7Exception    if the elements of the Mobile Ticket Bundle are encoded in a way which cannot be reproduced, so the
	 *                                                    data which the issuer signed is not known (a problem on the card side)
	 * @throws ReaderMts7Exception                        if the input is incomplete or malformed, as it was not read as MTS7 specifies (a problem with the
	 *                                                    reader)
	 * @throws VerifierMts7Exception                      if the card could not be verified because of a problem with the verifier. This is also the superclass
	 *                                                    of the four above, so catch it for any problem with the verifier.
	 */

	public Mts7Card create(Mts7ApduPayloads card) throws InvalidCardMts7Exception, ReaderMts7Exception, VerifierMts7Exception {
		Mts7Card result = new Mts7Card();

		// The card is checked as far as it can be before a problem with the reader is reported, so that a card which is not valid is to blame for that,
		// whatever else it did: door 2 needs the MTB, door 3 also the signature, and the application-related data is read last.

		// what is missing was not read, which is not the fault of the card, unless what was read already shows that the card is not valid
		if (!card.hasGetDataOutput()) {
			checkIncomplete(enricher, card);
			throw missing(null);
		}

		MobileTicketBundle mobileTicketBundle;
		try {
			mobileTicketBundle = mobileTicketBundleParser.parse(card.getGetDataOutput());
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

		long iid;
		try {
			iid = Long.parseLong(header.getIid());
		} catch (NumberFormatException e) {
			throw new InvalidCardMts7Exception("Invalid issuer id " + header.getIid(), e);
		}

		IccPublicKey iccPublicKey;

		IssuerPublicKey issuerPublicKey = participantPublicKeys.getIssuerPublicKey(iid, header.getKid());
		if (issuerPublicKey != null) {
			IccPublicKeyBuilder iccPublicKeyBuilder = new IccPublicKeyBuilder(iccPublicKeyFactory);
			iccPublicKeyBuilder.withEncodedSignedData(mobileTicketBundle.getSignedData());
			iccPublicKeyBuilder.withSignature(mobileTicketBundle.getSignature());
			iccPublicKeyBuilder.withIssuerSignatureProtectedHeader(header);
			iccPublicKeyBuilder.withIssuerPublicKey(issuerPublicKey);

			iccPublicKey = iccPublicKeyBuilder.build();
			result.setVerifiedTrustChain(true);
		} else if (participantPublicKeys.hasIssuerPublicKey(iid, header.getKid())) {
			// a key which is known, but which we cannot use, is not an unknown key, and not the fault of the card
			throw new UnableToConstructIssuerKeyException("Issuer public key " + header.getKid() + " of participant " + iid + " is not supported");
		} else if (trustUnknownRootKeys) {
			// The issuer key is unknown, so the issuer signature of the card certificate (door 2) cannot be checked. Take the public key of
			// the card from the certificate as it is, and only check that the card has the private key for it (door 3), as
			// VerifyKeyPairMts7CardFactory does. This does not say who issued the card, so the trust chain stays not verified.
			iccPublicKey = iccPublicKeyFactory.create(header);
		} else if (unknownIssuerKeyPolicy.isCardToBlame(iid, header.getKid(), participantPublicKeys, Instant.now())) {
			throw new UnknownIssuerKeyInvalidCardMts7Exception(iid, header.getKid());
		} else {
			// our keys may be out of date
			throw new OutdatedIssuerKeysException(iid, header.getKid());
		}

		// from the same token public key as the public key of the card, which could be created, so a problem here is expected to be with the verifier
		result.setThumbprint(thumbprintFactory.create(header));
		checkNotRevoked(revokedCards, result.getThumbprint());
		setCertificate(result, header);

		verifyPrivateKey(enricher, card, iccPublicKey);

		enrich(enricher, result, card);

		checkParticipantIdentifier(result, header);

		// last, as the card has passed all of the checks
		result.setVerifiedPrivateKeyPresent(true);

		return result;
	}

	/**
	 * @param problem the problem with the reader because of which the response is missing, or null if it is not known
	 * @return the problem, or {@linkplain MissingCardCommandsException} if it is not known
	 */

	static ReaderMts7Exception missing(ReaderMts7Exception problem) {
		if (problem != null) {
			return problem;
		}
		return new MissingCardCommandsException("Missing response from the card");
	}

	/**
	 * The card was not completely read. What was read of its application-related data may already show that it is not valid, and then the card is to blame for
	 * that, rather than the reader for not reading the rest.
	 */

	static void checkIncomplete(Mts7CardEnricher enricher, Mts7ApduPayloads card) throws InvalidCardMts7Exception {
		// the reader sends GET DATA of the application-related data, if it does, before GET (NEXT) DATA of the MTB
		enricher.checkIncomplete(card.getSelectApplicationOutput(), card.getApplicationRelatedDataOutput(), !card.hasGetDataOutput());
	}

	/**
	 * Door 3: check that the card has the private key, from its signature of the challenge.
	 */

	static void verifyPrivateKey(Mts7CardEnricher enricher, Mts7ApduPayloads card, IccPublicKey iccPublicKey)
			throws InvalidCardMts7Exception, ReaderMts7Exception, VerifierMts7Exception {
		if (!card.hasInternalAuthenticateOutput()) {
			checkIncomplete(enricher, card);
			// why the signature is missing, not any other response
			throw missing(card.getInternalAuthenticateProblem());
		}
		byte[] challenge = card.getInternalAuthenticateInput();
		if (challenge == null || challenge.length != Mts7ApduPayloadsFactory.CHALLENGE_LENGTH) {
			// a SHA-256 hash (MTS7 section 4.1.4)
			throw new MalformedCardCommandException("Challenge for internal authenticate of " + (challenge == null ? 0 : challenge.length) + " bytes, not "
					+ Mts7ApduPayloadsFactory.CHALLENGE_LENGTH);
		}
		iccPublicKey.verify(challenge, card.getInternalAuthenticateOutput());
	}

	/**
	 * Check the token identifier of a card against the cards which are revoked (MTS7 appendix A). The card with this thumbprint is the one which has the
	 * private key for it, which is verified after this, so a card which is rejected here is the revoked card, or one which is rejected anyway.
	 *
	 * @param revokedCards the cards which are revoked, or null if no card is
	 * @param thumbprint   the thumbprint of the public key of the card
	 * @throws RevokedCardInvalidCardMts7Exception if the card is revoked (a problem on the card side)
	 */

	public static void checkNotRevoked(RevokedCards revokedCards, byte[] thumbprint) throws RevokedCardInvalidCardMts7Exception {
		if (revokedCards != null && revokedCards.isRevoked(thumbprint.clone())) {
			throw new RevokedCardInvalidCardMts7Exception(thumbprint);
		}
	}

	/**
	 * Note on the card what its certificate (the Issuer Signature Protected Header) says about itself: who issued it, with which key, and for how long it is
	 * valid. The period is not checked against the time by this library (see {@linkplain Mts7Card#getExpires()}), so it is passed on to whoever uses the
	 * card. What is noted is only as the issuer wrote it if the trust chain of the card is verified.
	 *
	 * @param card   the card
	 * @param header the Issuer Signature Protected Header of the card
	 * @throws InvalidCardMts7Exception if <code>nbf</code> or <code>exp</code> is not a timestamp in the basic format of MTS8 (section 2.2), so that it
	 *                                  cannot be told for how long the certificate is valid (a problem on the card side). The issuer and its key are
	 *                                  then noted on the card, and neither end of the validity period
	 */

	public static void setCertificate(Mts7Card card, IssuerSignatureProtectedHeader header) throws InvalidCardMts7Exception {
		card.setIssuerIdentifier(header.getIid());
		card.setIssuerKeyIdentifier(header.getKid());

		// both, or neither: a card is not to have half of a validity period, if this throws and the card is used all the same (as the lenient factory does)
		Instant notBefore = parseTimestamp("nbf", header.getNbf());
		Instant expires = parseTimestamp("exp", header.getExp());

		card.setNotBefore(notBefore);
		card.setExpires(expires);
	}

	private static Instant parseTimestamp(String name, String timestamp) throws InvalidCardMts7Exception {
		if (timestamp == null) {
			// the certificate need not say
			return null;
		}
		try {
			return Mts8Timestamp.parse(timestamp);
		} catch (IllegalArgumentException e) {
			throw new InvalidCardMts7Exception("Invalid " + name + " of the card certificate: " + e.getMessage(), e);
		}
	}

	/**
	 * Check that the participant identifier in the application identifier of the card is the issuer of its certificate (<code>iid</code> in the Issuer
	 * Signature Protected Header).
	 * <p>
	 * The application identifier (version, participant identifier and serial, MTS7 section 3.1.2) is returned by the card as it is: no signature covers it.
	 * The issuer in the certificate is covered by the issuer signature, when the trust chain is verified. So the participant identifier is only worth
	 * something if it is the same as the issuer, and a card which says that it is of one participant, with a certificate from another, contradicts itself:
	 * the card is to blame. This does not make the serial any more trustworthy: nothing which the issuer signed has it, so only the thumbprint identifies a
	 * verified card.
	 *
	 * @param card   the card, which has been enriched with its application-related data
	 * @param header the Issuer Signature Protected Header of the card
	 * @throws InvalidCardMts7Exception if the issuer is not a number, or not the participant identifier of the card (a problem on the card side)
	 */

	public static void checkParticipantIdentifier(Mts7Card card, IssuerSignatureProtectedHeader header) throws InvalidCardMts7Exception {
		long iid;
		try {
			iid = Long.parseLong(header.getIid());
		} catch (NumberFormatException e) {
			throw new InvalidCardMts7Exception("Invalid issuer id " + header.getIid(), e);
		}
		Integer participantIdentifier = card.getParticipantIdentifier();
		if (participantIdentifier == null || participantIdentifier.longValue() != iid) {
			throw new InvalidCardMts7Exception(
					"Participant identifier " + participantIdentifier + " in the application identifier is not the issuer " + iid + " of the card certificate");
		}
	}

	/**
	 * Enrich the card with its application-related data, from the select application response or from GET DATA of it.
	 */

	static void enrich(Mts7CardEnricher enricher, Mts7Card result, Mts7ApduPayloads card) throws InvalidCardMts7Exception, ReaderMts7Exception {
		try {
			enricher.enrich(result, card.getSelectApplicationOutput(), card.getApplicationRelatedDataOutput());
		} catch (InsufficientCardCommandsException e) {
			// why it is missing, if known: from the select application response first, as GET DATA of it is only needed if it is not there
			if (card.hasSelectApplicationProblem()) {
				throw card.getSelectApplicationProblem();
			}
			throw card.hasApplicationRelatedDataProblem() ? card.getApplicationRelatedDataProblem() : e;
		}
	}

}
