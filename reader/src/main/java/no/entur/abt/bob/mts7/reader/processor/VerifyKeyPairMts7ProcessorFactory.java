package no.entur.abt.bob.mts7.reader.processor;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.Objects;
import java.util.concurrent.Executor;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;

/**
 * Factory for processors which verify that the card has the private key (not the key chain).
 *
 * <p>
 * This class is thread safe: the helpers which the processors share are thread safe, and each processor is used for one card only. So a single instance should
 * be shared by all card readers (and threads), which is also the cheapest way to use it.
 *
 * <p>
 * The processors run on the threads of an executor. A processor waits for the card reader to give it input, so the executor must be able to run all of the
 * processors which exist at the same time (a bounded pool with fewer threads than that will make them wait for each other), and must not run them on the thread
 * which reads the card (that thread would wait for itself). The executor belongs to the application, which shuts it down when it is no longer needed; the
 * factory neither creates nor shuts down any executors.
 */

public class VerifyKeyPairMts7ProcessorFactory implements Mts7ProcessorFactory {

	protected final IccPublicKeyFactory factory;

	protected final Mts7CardEnricher enricher;
	protected final CBORMapper cborMapper;
	protected final ThumbprintFactory thumbprintFactory;
	protected final Executor executor;
	protected final RevokedCards revokedCards;

	// the checks, shared by the processors
	private final Mts7CardVerifier verifier;

	/**
	 * Constructor.
	 *
	 * @param executor executor for the processors, which belongs to the caller
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyKeyPairMts7ProcessorFactory(Executor executor) throws NoSuchAlgorithmException {
		this(null, executor);
	}

	/**
	 * Constructor.
	 *
	 * @param provider security provider (for signatures and digests), or null for the default
	 * @param executor executor for the processors
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyKeyPairMts7ProcessorFactory(Provider provider, Executor executor) throws NoSuchAlgorithmException {
		this(provider, executor, null);
	}

	/**
	 * Constructor.
	 *
	 * @param provider     security provider (for signatures and digests), or null for the default
	 * @param executor     executor for the processors
	 * @param revokedCards the cards which are revoked, or null if no card is. A card which is revoked is rejected with
	 *                     {@linkplain no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception}. The certificate of the card is not
	 *                     verified here, so the token identifier which is checked is the one which the card states, and has the private key for.
	 * @throws NoSuchAlgorithmException if the digest algorithm is not available
	 */

	public VerifyKeyPairMts7ProcessorFactory(Provider provider, Executor executor, RevokedCards revokedCards) throws NoSuchAlgorithmException {
		this(new IccPublicKeyFactory(provider), new Mts7CardEnricher(), new CBORMapper(), new ThumbprintFactory(provider), executor, revokedCards);
	}

	/**
	 * Constructor for sharing the helpers with other factories. All of the helpers must be thread safe.
	 *
	 * @param factory           factory for the public key of the card
	 * @param enricher          card enricher
	 * @param cborMapper        CBOR mapper
	 * @param thumbprintFactory thumbprint factory
	 * @param executor          executor for the processors
	 */

	public VerifyKeyPairMts7ProcessorFactory(IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory,
			Executor executor) {
		this(factory, enricher, cborMapper, thumbprintFactory, executor, null);
	}

	/**
	 * Constructor for sharing the helpers with other factories. All of the helpers must be thread safe.
	 *
	 * @param factory           factory for the public key of the card
	 * @param enricher          card enricher
	 * @param cborMapper        CBOR mapper
	 * @param thumbprintFactory thumbprint factory
	 * @param executor          executor for the processors
	 * @param revokedCards      the cards which are revoked, or null if no card is
	 */

	public VerifyKeyPairMts7ProcessorFactory(IccPublicKeyFactory factory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory,
			Executor executor, RevokedCards revokedCards) {
		this.factory = factory;
		this.enricher = enricher;
		this.cborMapper = cborMapper;
		this.thumbprintFactory = thumbprintFactory;
		// fail now rather than for the first card
		this.executor = Objects.requireNonNull(executor, "executor");
		this.revokedCards = revokedCards;
		this.verifier = Mts7CardVerifier.keyPairOnly(factory, enricher, cborMapper, thumbprintFactory, revokedCards);
	}

	/**
	 * @return the checks which this factory takes a card through
	 */

	public Mts7CardVerifier getVerifier() {
		return verifier;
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

	public VerifyKeyPairMts7Processor create() {
		return new VerifyKeyPairMts7Processor(verifier, executor);
	}

}
