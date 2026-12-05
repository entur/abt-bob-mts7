package no.entur.abt.bob.mts7.reader.processor;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.Objects;
import java.util.concurrent.Executor;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;

/**
 * Factory for processors which verify that the card has the private key, and the key chain.
 *
 * <p>
 * By default, a card whose root key (the public key of its issuer, by <code>iid</code> and <code>kid</code>) is not among the
 * {@linkplain ParticipantPublicKeys} is rejected: the card is to blame, unless no keys are loaded at all, which is a problem with the verifier (see
 * {@linkplain no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy}). With {@linkplain Builder#withTrustUnknownRootKeys(boolean)}, such a card is accepted
 * if it proves that it has the private key (as with {@linkplain VerifyKeyPairMts7ProcessorFactory}), and
 * {@linkplain no.entur.abt.bob.mts7.api.Mts7Card#isVerifiedTrustChain()} is false. A card whose root key is known must still pass both checks.
 *
 * <p>
 * This class is thread safe: the helpers which the processors share (including the {@linkplain ParticipantPublicKeys}) are thread safe, and each processor is
 * used for one card only. So a single instance should be shared by all card readers (and threads), which is also the cheapest way to use it.
 *
 * <p>
 * The processors run on the threads of an executor. A processor waits for the card reader to give it input, so the executor must be able to run all of the
 * processors which exist at the same time (a bounded pool with fewer threads than that will make them wait for each other), and must not run them on the thread
 * which reads the card (that thread would wait for itself). The executor belongs to the application, which shuts it down when it is no longer needed; the
 * factory neither creates nor shuts down any executors.
 */

public class VerifyTrustChainMts7ProcessorFactory implements Mts7ProcessorFactory {

	protected final ParticipantPublicKeys participantPublicKeys;
	protected final boolean trustUnknownRootKeys;
	private final UnknownIssuerKeyPolicy unknownIssuerKeyPolicy;
	private final RevokedCards revokedCards;
	protected final IccPublicKeyFactory factory;

	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final ThumbprintFactory thumbprintFactory;
	protected final Executor executor;

	// the checks, shared by the processors
	private final Mts7CardVerifier verifier;

	/**
	 * @return a builder of a factory, for other options than the issuer keys, the provider and the executor
	 */

	public static Builder newBuilder() {
		return new Builder();
	}

	/**
	 * Builds a factory. The issuer keys and the executor are required. The helpers which are not given are created with the provider; give them to share
	 * them with other factories.
	 */

	public static class Builder {

		private ParticipantPublicKeys participantPublicKeys;
		private RevokedCards revokedCards;
		private Provider provider;
		private boolean trustUnknownRootKeys;
		private UnknownIssuerKeyPolicy unknownIssuerKeyPolicy = UnknownIssuerKeyPolicy.blameCardIfKeysLoaded();
		private IccPublicKeyFactory iccPublicKeyFactory;
		private Mts7CardEnricher enricher;
		private CBORMapper cborMapper;
		private ThumbprintFactory thumbprintFactory;
		private Executor executor;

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
		 * @param executor executor for the processors (see the class documentation)
		 * @return this builder
		 */

		public Builder withExecutor(Executor executor) {
			this.executor = executor;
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
		 * @param revokedCards the cards which are revoked, and so rejected; by default no card is
		 * @return this builder
		 */

		public Builder withRevokedCards(RevokedCards revokedCards) {
			this.revokedCards = revokedCards;
			return this;
		}

		/**
		 * @return the factory
		 * @throws NoSuchAlgorithmException if the digest algorithm is not available
		 * @throws IllegalStateException    if no issuer keys or no executor were given
		 */

		public VerifyTrustChainMts7ProcessorFactory build() throws NoSuchAlgorithmException {
			if (participantPublicKeys == null) {
				throw new IllegalStateException("Expected the issuer keys");
			}
			if (executor == null) {
				throw new IllegalStateException("Expected an executor");
			}
			return new VerifyTrustChainMts7ProcessorFactory(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy,
					iccPublicKeyFactory != null ? iccPublicKeyFactory : new IccPublicKeyFactory(provider), enricher != null ? enricher : new Mts7CardEnricher(),
					cborMapper != null ? cborMapper : new CBORMapper(), thumbprintFactory != null ? thumbprintFactory : new ThumbprintFactory(provider), executor,
					revokedCards);
		}
	}

	/**
	 * Constructor, with the default helpers (see {@linkplain #newBuilder()} for the other options).
	 *
	 * @param participantPublicKeys issuer keys, shared with other factories and threads
	 * @param executor              executor for the processors
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyTrustChainMts7ProcessorFactory(ParticipantPublicKeys participantPublicKeys, Executor executor) throws NoSuchAlgorithmException {
		this(participantPublicKeys, null, executor);
	}

	/**
	 * Constructor, with the default helpers (see {@linkplain #newBuilder()} for the other options).
	 *
	 * @param participantPublicKeys issuer keys, shared with other factories and threads
	 * @param provider              security provider (for signatures and digests), or null for the default
	 * @param executor              executor for the processors
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyTrustChainMts7ProcessorFactory(ParticipantPublicKeys participantPublicKeys, Provider provider, Executor executor)
			throws NoSuchAlgorithmException {
		this(participantPublicKeys, false, UnknownIssuerKeyPolicy.blameCardIfKeysLoaded(), new IccPublicKeyFactory(provider), new Mts7CardEnricher(),
				new CBORMapper(), new ThumbprintFactory(provider), executor);
	}

	/**
	 * Constructor for the builder and for subclasses. All of the helpers must be thread safe.
	 *
	 * @param participantPublicKeys  issuer keys, shared with other factories and threads
	 * @param trustUnknownRootKeys   whether to accept a card whose root key is not among the issuer keys, if it proves that it has the private key
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys (unless trustUnknownRootKeys)
	 * @param factory                factory for the public key of the card
	 * @param enricher               card enricher
	 * @param cborMapper             CBOR mapper
	 * @param thumbprintFactory      thumbprint factory
	 * @param executor               executor for the processors
	 */

	protected VerifyTrustChainMts7ProcessorFactory(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, Executor executor) {
		this(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy, factory, enricher, cborMapper, thumbprintFactory, executor, null);
	}

	/**
	 * Constructor for the builder and for subclasses, as the one above, and with the cards which are revoked.
	 *
	 * @param participantPublicKeys  issuer keys, shared with other factories and threads
	 * @param trustUnknownRootKeys   whether to accept a card whose root key is not among the issuer keys, if it proves that it has the private key
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys (unless trustUnknownRootKeys)
	 * @param factory                factory for the public key of the card
	 * @param enricher               card enricher
	 * @param cborMapper             CBOR mapper
	 * @param thumbprintFactory      thumbprint factory
	 * @param executor               executor for the processors
	 * @param revokedCards           the cards which are revoked, or null if no card is
	 */

	protected VerifyTrustChainMts7ProcessorFactory(ParticipantPublicKeys participantPublicKeys, boolean trustUnknownRootKeys,
			UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper,
			ThumbprintFactory thumbprintFactory, Executor executor, RevokedCards revokedCards) {
		this.revokedCards = revokedCards;
		this.participantPublicKeys = participantPublicKeys;
		this.trustUnknownRootKeys = trustUnknownRootKeys;
		this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
		this.factory = factory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.thumbprintFactory = thumbprintFactory;
		// fail now rather than for the first card
		this.executor = Objects.requireNonNull(executor, "executor");
		this.verifier = Mts7CardVerifier.trustChain(participantPublicKeys, trustUnknownRootKeys, unknownIssuerKeyPolicy, factory, enricher, cborMapper,
				thumbprintFactory, revokedCards);
	}

	/**
	 * @return the checks which this factory takes a card through
	 */

	public Mts7CardVerifier getVerifier() {
		return verifier;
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
		return factory;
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

	public VerifyTrustChainMts7Processor create() {
		return new VerifyTrustChainMts7Processor(verifier, executor);
	}

}
