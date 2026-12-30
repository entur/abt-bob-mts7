package no.entur.abt.bob.mts7.core;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.Objects;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;

/**
 * The options which the builders of all the factories which verify the trust chain of a card have in common. The helpers which are not given are created with
 * the provider; give them to share them with other factories.
 *
 * @param <B> the type of the builder, which the methods return
 */

public abstract class AbstractTrustChainBuilder<B extends AbstractTrustChainBuilder<B>> {

	protected Provider provider;
	protected UnknownIssuerKeyPolicy unknownIssuerKeyPolicy = UnknownIssuerKeyPolicy.blameCardIfKeysLoaded();
	protected RevokedCards revokedCards;

	// null if not given
	protected IccPublicKeyFactory iccPublicKeyFactory;
	protected Mts7CardEnricher enricher;
	protected CBORMapper cborMapper;
	protected ThumbprintFactory thumbprintFactory;

	/**
	 * @return this builder
	 */

	protected abstract B self();

	/**
	 * @param provider security provider (for signatures and digests) of the helpers which are not given, and of the issuer keys if the factory creates them,
	 *                 or null for the default
	 * @return this builder
	 */

	public B withProvider(Provider provider) {
		this.provider = provider;
		return self();
	}

	/**
	 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys, for example depending on whether the keys were
	 *                               updated recently (by default the card, unless no keys are loaded at all). It is not asked if unknown root keys are trusted.
	 * @return this builder
	 */

	public B withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy unknownIssuerKeyPolicy) {
		this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
		return self();
	}

	/**
	 * @param revokedCards the cards which are revoked, and so rejected ({@linkplain RevokedCardInvalidCardMts7Exception}); by default no card is
	 * @return this builder
	 */

	public B withRevokedCards(RevokedCards revokedCards) {
		this.revokedCards = revokedCards;
		return self();
	}

	/**
	 * @param iccPublicKeyFactory factory for the public key of the card, which must be thread safe
	 * @return this builder
	 */

	public B withIccPublicKeyFactory(IccPublicKeyFactory iccPublicKeyFactory) {
		this.iccPublicKeyFactory = iccPublicKeyFactory;
		return self();
	}

	/**
	 * @param enricher card enricher, which must be thread safe
	 * @return this builder
	 */

	public B withEnricher(Mts7CardEnricher enricher) {
		this.enricher = enricher;
		return self();
	}

	/**
	 * @param cborMapper CBOR mapper, which must be thread safe
	 * @return this builder
	 */

	public B withCborMapper(CBORMapper cborMapper) {
		this.cborMapper = cborMapper;
		return self();
	}

	/**
	 * @param thumbprintFactory thumbprint factory, which must be thread safe
	 * @return this builder
	 */

	public B withThumbprintFactory(ThumbprintFactory thumbprintFactory) {
		this.thumbprintFactory = thumbprintFactory;
		return self();
	}

	protected IccPublicKeyFactory iccPublicKeyFactoryOrDefault() {
		return iccPublicKeyFactory != null ? iccPublicKeyFactory : new IccPublicKeyFactory(provider);
	}

	protected Mts7CardEnricher enricherOrDefault() {
		return enricher != null ? enricher : new Mts7CardEnricher();
	}

	protected CBORMapper cborMapperOrDefault() {
		return cborMapper != null ? cborMapper : new CBORMapper();
	}

	protected ThumbprintFactory thumbprintFactoryOrDefault() throws NoSuchAlgorithmException {
		return thumbprintFactory != null ? thumbprintFactory : new ThumbprintFactory(provider);
	}
}
