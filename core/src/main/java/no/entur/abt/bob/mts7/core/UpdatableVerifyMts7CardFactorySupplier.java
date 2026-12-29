package no.entur.abt.bob.mts7.core;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadata;

/**
 * Holds the current {@linkplain VerifyMts7CardFactory}, which verifies MTS7 cards against the issuer public keys (root keys) of a participant metadata set, and
 * replaces it when a new set is loaded (see {@linkplain #update(VerifiedParticipantMetadata, Instant)}).
 * <p>
 * The factory never trusts unknown root keys: a card whose root key is not in the set is rejected. Until a set has been loaded there are no issuer keys, so no
 * card is verified: that is a problem with the verifier ({@linkplain OutdatedIssuerKeysException}), not an invalid card, whatever the policy. A new set
 * replaces the factory only when it has changed, so that the factory in use keeps the issuer keys it has already created. A key which is no longer in the set
 * is no longer used (key rollover).
 * <p>
 * Before a new set is used, all of its issuer keys are created, and the set is checked; it is refused if
 * <ul>
 * <li>fewer than a minimum number of its issuer keys can be used, so that a set of keys which cannot be used (garbage) is never used,</li>
 * <li>fewer than a minimum number of participants have an issuer key which can be used,</li>
 * <li>a required participant does not have an issuer key which can be used, or</li>
 * <li>more than a maximum number of its issuer keys cannot be used, so that a few keys which cannot be used do not stop an update, but many do.</li>
 * </ul>
 * The issuer keys in use are then kept, so if the set withdraws one of them, that key is still trusted. So let someone look into a set which is refused, and
 * change the limits if the set is right, for example if a required participant has left.
 * <p>
 * A set which is older than the one in use, as its serial is lower, is refused too, as it may have keys which are withdrawn since. So is one without a serial,
 * if the one in use has one.
 * <p>
 * If the sets stop coming, the keys in use are used until there is a new set, however long that takes. With
 * {@linkplain Builder#withStopWhenExpired(boolean)}, no card is verified after the publisher says that the set is no longer valid
 * ({@linkplain VerifiedParticipantMetadata#getNotValidAfter()}), which is also a problem with the verifier ({@linkplain OutdatedIssuerKeysException}).
 * <p>
 * A card whose issuer key cannot be used is a problem with the verifier ({@linkplain UnableToConstructIssuerKeyException}), not an invalid card.
 * <p>
 * The issuer keys say how fresh they are (see {@linkplain ParticipantPublicKeys}), if the supplier is told: when a set was loaded from its source
 * ({@linkplain #update(VerifiedParticipantMetadata, Instant)}), and when the source says that the set in use is still up to date
 * ({@linkplain #confirmUpToDate(Instant)}). A policy like {@linkplain UnknownIssuerKeyPolicy#blameCardIfConfirmedWithin(java.time.Duration)} goes by that.
 * <p>
 * Instances are thread safe.
 */

public class UpdatableVerifyMts7CardFactorySupplier implements VerifyMts7CardFactorySupplier {

	private static final Logger LOGGER = LoggerFactory.getLogger(UpdatableVerifyMts7CardFactorySupplier.class);

	/**
	 * By default, a set must have at least one issuer key which can be used.
	 */

	public static final int DEFAULT_MINIMUM_VALID_KEYS = 1;

	/**
	 * By default, there is no limit to the number of issuer keys which cannot be used.
	 */

	public static final int DEFAULT_MAXIMUM_INVALID_KEYS = Integer.MAX_VALUE;

	/**
	 * By default, a set must have at least one participant with an issuer key which can be used.
	 */

	public static final int DEFAULT_MINIMUM_PARTICIPANTS = 1;

	public static Builder newBuilder() {
		return new Builder();
	}

	public static class Builder {

		private Provider provider;
		private boolean stopWhenExpired;
		private RevokedCards revokedCards;
		private IccPublicKeyFactory iccPublicKeyFactory;
		private Mts7CardEnricher enricher;
		private CBORMapper cborMapper;
		private ThumbprintFactory thumbprintFactory;
		private int minimumValidKeys = DEFAULT_MINIMUM_VALID_KEYS;
		private int maximumInvalidKeys = DEFAULT_MAXIMUM_INVALID_KEYS;
		private int minimumParticipants = DEFAULT_MINIMUM_PARTICIPANTS;
		private Set<Long> requiredParticipants = new TreeSet<>();
		private UnknownIssuerKeyPolicy unknownIssuerKeyPolicy = UnknownIssuerKeyPolicy.blameCardIfKeysLoaded();

		/**
		 * @param unknownIssuerKeyPolicy who is to blame for a card whose issuer key is not among the issuer keys, for example depending on whether the keys
		 *                               were updated recently (by default the card, unless no keys are loaded at all)
		 * @return this builder
		 */

		public Builder withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy unknownIssuerKeyPolicy) {
			this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
			return this;
		}

		/**
		 * @param provider security provider (for signatures), or null for the default
		 * @return this builder
		 */

		public Builder withProvider(Provider provider) {
			this.provider = provider;
			return this;
		}

		/**
		 * @param minimumValidKeys the minimum number of issuer keys of a set which can be used; at least 1
		 * @return this builder
		 */

		public Builder withMinimumValidKeys(int minimumValidKeys) {
			this.minimumValidKeys = minimumValidKeys;
			return this;
		}

		/**
		 * @param maximumInvalidKeys the maximum number of issuer keys of a set which cannot be used; at least 0
		 * @return this builder
		 */

		public Builder withMaximumInvalidKeys(int maximumInvalidKeys) {
			this.maximumInvalidKeys = maximumInvalidKeys;
			return this;
		}

		/**
		 * @param minimumParticipants the minimum number of participants of a set with an issuer key which can be used; at least 1
		 * @return this builder
		 */

		public Builder withMinimumParticipants(int minimumParticipants) {
			this.minimumParticipants = minimumParticipants;
			return this;
		}

		/**
		 * @param requiredParticipants ids of participants which a set must have, each with an issuer key which can be used
		 * @return this builder
		 */

		public Builder withRequiredParticipants(Collection<Long> requiredParticipants) {
			this.requiredParticipants.addAll(requiredParticipants);
			return this;
		}

		/**
		 * @param pid id of a participant which a set must have, with an issuer key which can be used
		 * @return this builder
		 */

		public Builder withRequiredParticipant(long pid) {
			this.requiredParticipants.add(pid);
			return this;
		}

		/**
		 * Whether to stop verifying cards when the set in use is no longer valid, as the publisher has signed
		 * ({@linkplain VerifiedParticipantMetadata#getNotValidAfter()}). Without this, the issuer keys are used until there is a new set, however long that
		 * takes, for example because the device is offline. A key which is withdrawn in the meantime is then still trusted.
		 *
		 * @param stopWhenExpired true to stop; by default the issuer keys are still used
		 * @return this builder
		 */

		public Builder withStopWhenExpired(boolean stopWhenExpired) {
			this.stopWhenExpired = stopWhenExpired;
			return this;
		}

		/**
		 * @param revokedCards the cards which are revoked, and so rejected by the factories of this supplier; by default no card is
		 * @return this builder
		 */

		public Builder withRevokedCards(RevokedCards revokedCards) {
			this.revokedCards = revokedCards;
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
		 * @return the supplier, without a set (so it verifies no card until a set is loaded, which is a problem with the verifier)
		 * @throws IllegalArgumentException if a limit is out of range
		 */

		public UpdatableVerifyMts7CardFactorySupplier build() {
			if (minimumValidKeys < 1) {
				// a set of keys which cannot be used would be accepted
				throw new IllegalArgumentException("The minimum number of valid keys must be at least 1, not " + minimumValidKeys);
			}
			if (maximumInvalidKeys < 0) {
				throw new IllegalArgumentException("The maximum number of invalid keys must be at least 0, not " + maximumInvalidKeys);
			}
			if (minimumParticipants < 1) {
				throw new IllegalArgumentException("The minimum number of participants must be at least 1, not " + minimumParticipants);
			}
			return new UpdatableVerifyMts7CardFactorySupplier(provider, minimumValidKeys, maximumInvalidKeys, minimumParticipants, requiredParticipants,
					unknownIssuerKeyPolicy, stopWhenExpired, revokedCards, iccPublicKeyFactory, enricher, cborMapper, thumbprintFactory);
		}
	}

	private final Provider provider;
	private final int minimumValidKeys;
	private final int maximumInvalidKeys;
	private final int minimumParticipants;
	private final Set<Long> requiredParticipants;
	private final UnknownIssuerKeyPolicy unknownIssuerKeyPolicy;
	private final boolean stopWhenExpired;
	private final RevokedCards revokedCards;
	private final IccPublicKeyFactory iccPublicKeyFactory;
	private final Mts7CardEnricher enricher;
	private final CBORMapper cborMapper;
	private final ThumbprintFactory thumbprintFactory;

	// replaced as a whole, so that the set, the keys and the factory always belong together
	private volatile Current current;

	// without issuer keys, for when no set has been loaded, or it is no longer valid
	private final Current none;

	/**
	 * Constructor, with the default limits (see {@linkplain #newBuilder()} for others).
	 *
	 * @param provider security provider (for signatures), or null for the default
	 */

	public UpdatableVerifyMts7CardFactorySupplier(Provider provider) {
		this(provider, DEFAULT_MINIMUM_VALID_KEYS, DEFAULT_MAXIMUM_INVALID_KEYS, DEFAULT_MINIMUM_PARTICIPANTS, Collections.<Long>emptySet(),
				UnknownIssuerKeyPolicy.blameCardIfKeysLoaded());
	}

	protected UpdatableVerifyMts7CardFactorySupplier(Provider provider, int minimumValidKeys, int maximumInvalidKeys, int minimumParticipants,
			Set<Long> requiredParticipants, UnknownIssuerKeyPolicy unknownIssuerKeyPolicy) {
		this(provider, minimumValidKeys, maximumInvalidKeys, minimumParticipants, requiredParticipants, unknownIssuerKeyPolicy, null);
	}

	protected UpdatableVerifyMts7CardFactorySupplier(Provider provider, int minimumValidKeys, int maximumInvalidKeys, int minimumParticipants,
			Set<Long> requiredParticipants, UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, RevokedCards revokedCards) {
		this(provider, minimumValidKeys, maximumInvalidKeys, minimumParticipants, requiredParticipants, unknownIssuerKeyPolicy, false, revokedCards, null, null,
				null, null);
	}

	protected UpdatableVerifyMts7CardFactorySupplier(Provider provider, int minimumValidKeys, int maximumInvalidKeys, int minimumParticipants,
			Set<Long> requiredParticipants, UnknownIssuerKeyPolicy unknownIssuerKeyPolicy, boolean stopWhenExpired, RevokedCards revokedCards,
			IccPublicKeyFactory iccPublicKeyFactory, Mts7CardEnricher enricher, CBORMapper cborMapper, ThumbprintFactory thumbprintFactory) {
		this.stopWhenExpired = stopWhenExpired;
		this.revokedCards = revokedCards;
		this.unknownIssuerKeyPolicy = Objects.requireNonNull(unknownIssuerKeyPolicy, "unknownIssuerKeyPolicy");
		this.provider = provider;
		this.minimumValidKeys = minimumValidKeys;
		this.maximumInvalidKeys = maximumInvalidKeys;
		this.minimumParticipants = minimumParticipants;
		this.requiredParticipants = Collections.unmodifiableSet(new TreeSet<>(requiredParticipants));
		this.iccPublicKeyFactory = iccPublicKeyFactory != null ? iccPublicKeyFactory : new IccPublicKeyFactory(provider);
		this.enricher = enricher != null ? enricher : new Mts7CardEnricher();
		this.cborMapper = cborMapper != null ? cborMapper : new CBORMapper();
		this.thumbprintFactory = thumbprintFactory != null ? thumbprintFactory : createThumbprintFactory(provider);
		this.none = build(null, null);
		this.current = none;
	}

	private static ThumbprintFactory createThumbprintFactory(Provider provider) {
		try {
			return new ThumbprintFactory(provider);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("Unable to create thumbprint factory", e);
		}
	}

	/**
	 * Ask for it for each card, and do not keep it, as that is how a new set, and the end of the validity of the one in use, take effect.
	 *
	 * @return the factory for the current issuer keys, which can be shared by all threads; until a set has been loaded, or if it is no longer valid and
	 *         the supplier is to stop then, it verifies no card, which is a problem with the verifier ({@linkplain OutdatedIssuerKeysException}), not an invalid
	 *         card
	 */

	@Override
	public VerifyMts7CardFactory getVerifyMts7CardFactory() {
		Current current = this.current;
		Instant notValidAfter = current.notValidAfter;
		if (stopWhenExpired && notValidAfter != null && Instant.now().isAfter(notValidAfter)) {
			return none.factory;
		}
		return current.factory;
	}

	/**
	 * @return the current issuer keys (empty until a set has been loaded), also if the set is no longer valid
	 */

	public ParticipantPublicKeys getParticipantPublicKeys() {
		return current.keys;
	}

	/**
	 * @return whether no card is verified when the set in use is no longer valid
	 */

	public boolean isStopWhenExpired() {
		return stopWhenExpired;
	}

	/**
	 * @return who is to blame for a card whose issuer key is not among the issuer keys, once a set has been loaded
	 */

	public UnknownIssuerKeyPolicy getUnknownIssuerKeyPolicy() {
		return unknownIssuerKeyPolicy;
	}

	public int getMinimumValidKeys() {
		return minimumValidKeys;
	}

	public int getMaximumInvalidKeys() {
		return maximumInvalidKeys;
	}

	public int getMinimumParticipants() {
		return minimumParticipants;
	}

	/**
	 * @return the ids of the participants which a set must have, each with an issuer key which can be used
	 */

	public Set<Long> getRequiredParticipants() {
		return requiredParticipants;
	}

	/**
	 * Use a participant metadata set. If its participants are equal to those of the one in use, the issuer keys in use are kept, and (if the time is given)
	 * noted to be still up to date at that time.
	 * <p>
	 * All of the issuer keys of the set are created, each key which cannot be used is logged, and the set is checked (see the class documentation).
	 * <p>
	 * The participant metadata, including all nested objects and collections (such as keys), must not be mutated during or after this call. The metadata
	 * objects are retained without a deep copy; mutating them can cause changed metadata to be treated as unchanged.
	 *
	 * @param metadata           the verified set
	 * @param loadedFromSourceAt when the set was loaded from its source (downloaded), or null if not known. For a set which is read from a copy which was
	 *                           stored earlier, it is when that copy was loaded from the source, not now. It is only for the
	 *                           {@linkplain UnknownIssuerKeyPolicy}: which set is newer, and for how long it is valid, is for the publisher to say.
	 * @throws IllegalArgumentException if the set does not pass the checks, or is older than the one in use; the issuer keys in use are kept
	 */

	public synchronized void update(VerifiedParticipantMetadata metadata, Instant loadedFromSourceAt) {
		List<ParticipantMetadata> participants = metadata.getParticipantMetadata();
		Long serial = metadata.getSerial();
		Instant notValidAfter = stopWhenExpired ? metadata.getNotValidAfter() : null;
		if (current.serial != null && (serial == null || serial < current.serial)) {
			throw new IllegalArgumentException("The participant metadata has serial " + serial + ", and the one in use has " + current.serial
					+ ", which is newer; keeping the issuer keys in use");
		}
		if (participants.equals(current.participants)) {
			LOGGER.debug("Participant metadata unchanged, keeping the issuer keys in use");
			if (loadedFromSourceAt != null) {
				current.keys.confirmUpToDate(loadedFromSourceAt);
			}
			current.serial = serial;
			current.notValidAfter = notValidAfter;
			return;
		}
		Current updated = build(Collections.unmodifiableList(new ArrayList<>(participants)), loadedFromSourceAt);

		int valid = 0;
		int invalid = 0;
		Set<Long> participantsWithValidKeys = new TreeSet<>();
		for (ParticipantPublicKeys.Issuer issuer : updated.keys.getIssuers()) {
			List<UnableToConstructIssuerKeyException> failures = issuer.createKeys();
			for (UnableToConstructIssuerKeyException e : failures) {
				LOGGER.warn("Issuer key which cannot be used: {}", e.getMessage(), e.getCause());
			}
			List<ParticipantPublicKeys.IssuerKey> unsupported = issuer.getUnsupportedKeys();
			for (ParticipantPublicKeys.IssuerKey key : unsupported) {
				LOGGER.warn("Issuer key which cannot be used: unsupported type of key {} for participant {}", key.getKeyId(), issuer.getPid());
			}
			int issuerInvalid = failures.size() + unsupported.size();
			int issuerValid = issuer.getKeyIds().size() - issuerInvalid;

			valid += issuerValid;
			invalid += issuerInvalid;
			if (issuerValid > 0) {
				participantsWithValidKeys.add(issuer.getPid());
			}
		}

		if (valid < minimumValidKeys) {
			throw new IllegalArgumentException("The participant metadata has " + valid + " issuer keys which can be used, at least " + minimumValidKeys
					+ " are required; keeping the issuer keys in use");
		}
		if (participantsWithValidKeys.size() < minimumParticipants) {
			throw new IllegalArgumentException("The participant metadata has " + participantsWithValidKeys.size()
					+ " participants with issuer keys which can be used, at least " + minimumParticipants + " are required; keeping the issuer keys in use");
		}
		Set<Long> missing = new TreeSet<>(requiredParticipants);
		missing.removeAll(participantsWithValidKeys);
		if (!missing.isEmpty()) {
			throw new IllegalArgumentException("The participant metadata has no issuer keys which can be used for the required participants " + missing
					+ "; keeping the issuer keys in use");
		}
		if (invalid > maximumInvalidKeys) {
			throw new IllegalArgumentException("The participant metadata has " + invalid + " issuer keys which cannot be used, at most " + maximumInvalidKeys
					+ " are accepted; keeping the issuer keys in use");
		}
		updated.serial = serial;
		updated.notValidAfter = notValidAfter;
		current = updated;
		LOGGER.info("Issuer keys updated: {} participants ({} with issuer keys which can be used), {} issuer keys which can be used, {} which cannot",
				participants.size(), participantsWithValidKeys.size(), valid, invalid);
	}

	/**
	 * Note that the source said that the set in use is still up to date, for example because the participant metadata has not been modified since it was
	 * loaded. Nothing happens before a set has been loaded. This does not make the set valid for longer, as only the publisher can.
	 *
	 * @param checkedAt when the source said so
	 */

	public synchronized void confirmUpToDate(Instant checkedAt) {
		Objects.requireNonNull(checkedAt, "checkedAt");
		if (current.participants != null) {
			current.keys.confirmUpToDate(checkedAt);
		}
	}

	/**
	 * @param participants       the set, or null if none has been loaded yet
	 * @param loadedFromSourceAt when the set was loaded from its source, or null if not known
	 */

	private Current build(List<ParticipantMetadata> participants, Instant loadedFromSourceAt) {
		try {
			ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
					.withProvider(provider)
					.withConfirmedUpToDateAt(loadedFromSourceAt)
					.withParticipants(withKeysOnly(participants != null ? participants : Collections.<ParticipantMetadata>emptyList()))
					.build();
			// never trust unknown root keys, not even before a set has been loaded. Until then there are no keys, which is not the fault of the card
			UnknownIssuerKeyPolicy policy = participants != null ? unknownIssuerKeyPolicy : UnknownIssuerKeyPolicy.blameKeys();
			VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
					.withParticipantPublicKeys(keys)
					.withProvider(provider)
					.withUnknownIssuerKeyPolicy(policy)
					.withIccPublicKeyFactory(iccPublicKeyFactory)
					.withEnricher(enricher)
					.withCborMapper(cborMapper)
					.withThumbprintFactory(thumbprintFactory)
					.withRevokedCards(revokedCards)
					.build();
			return new Current(participants, keys, factory);
		} catch (Exception e) {
			throw new IllegalStateException("Unable to create issuer keys", e);
		}
	}

	/**
	 * @return the participants with only what is needed for the issuer keys, one per participant id. A null entry is skipped, as when the issuer keys are built
	 *         (see {@linkplain ParticipantPublicKeys.Builder#build()}).
	 */

	private static List<ParticipantMetadata> withKeysOnly(List<ParticipantMetadata> participants) {
		Map<Long, ParticipantMetadata> result = new LinkedHashMap<>();
		for (ParticipantMetadata participant : participants) {
			if (participant == null) {
				LOGGER.warn("Skipping null participant metadata entry");
				continue;
			}
			List<MtbJwkPublic> keys = participant.getMtbPublicKeys() == null ? Collections.<MtbJwkPublic>emptyList() : participant.getMtbPublicKeys();
			result.put(participant.getPid(),
					new ParticipantMetadata().pid(participant.getPid()).organisationName(participant.getOrganisationName()).mtbPublicKeys(keys));
		}
		return new ArrayList<>(result.values());
	}

	private static final class Current {

		private final List<ParticipantMetadata> participants;
		private final ParticipantPublicKeys keys;
		private final VerifyMts7CardFactory factory;
		// guarded by the supplier; null if not known
		private Long serial;
		// null if there is no limit, or it is not to be used
		private volatile Instant notValidAfter;

		private Current(List<ParticipantMetadata> participants, ParticipantPublicKeys keys, VerifyMts7CardFactory factory) {
			this.participants = participants;
			this.keys = keys;
			this.factory = factory;
		}
	}

}
