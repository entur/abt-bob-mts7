package no.entur.abt.bob.mts7.core.pki;

import java.security.Provider;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicReference;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;

/**
 * 
 * Lazy key cache.
 * <p>
 * Instances are thread safe, so a single instance should be shared by all threads. The keys are created when first used; see {@linkplain #createKeys()} (or
 * {@linkplain no.entur.abt.bob.mts7.core.warmup.Mts7Warmup}) for creating them in advance, and {@linkplain #getIssuers()} with
 * {@linkplain Issuer#getUnsupportedKeys()} for the keys whose type is not supported.
 * <p>
 * The keys also say how fresh they are, for whoever must decide whether a key which is not among them is missing because the keys are out of date (see
 * {@linkplain no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy}):
 * <ul>
 * <li>{@linkplain #getLoadedFromSourceAt()}: when the keys were loaded from their source (the participant metadata as it was downloaded),</li>
 * <li>{@linkplain #getCheckedUpToDateAt()}: when the source last said that the keys are still up to date,</li>
 * <li>{@linkplain #getLoadedLocallyAt()}: when these keys were built here, for example from a copy which was stored earlier.</li>
 * </ul>
 * The times of the source are given by whoever loads the keys, and are null if not given.
 * 
 */

public class ParticipantPublicKeys {

	private static final Logger LOGGER = LoggerFactory.getLogger(ParticipantPublicKeys.class);

	public static Builder newBuilder() {
		return new Builder();
	}

	public static class Builder {

		private List<ParticipantMetadata> items = new ArrayList<>();
		private Provider provider;
		private Instant loadedFromSourceAt;
		private Instant loadedLocallyAt;

		/**
		 * @param loadedFromSourceAt when the participants were loaded from their source (downloaded), or null if not known. For participants which are read
		 *                           from a copy which was stored earlier, it is when that copy was loaded from the source.
		 * @return this builder
		 */

		public Builder withLoadedFromSourceAt(Instant loadedFromSourceAt) {
			this.loadedFromSourceAt = loadedFromSourceAt;
			return this;
		}

		/**
		 * @param loadedLocallyAt when the keys are built here, or null for now
		 * @return this builder
		 */

		public Builder withLoadedLocallyAt(Instant loadedLocallyAt) {
			this.loadedLocallyAt = loadedLocallyAt;
			return this;
		}

		public Builder withProvider(Provider provider) {
			this.provider = provider;
			return this;
		}

		/**
		 * @param items the participants, which replace those given so far. The list is copied, so it can be one which cannot be modified, and is not modified
		 *              by {@linkplain #withParticipant(ParticipantMetadata)}.
		 * @return this builder
		 */

		public Builder withParticipants(List<ParticipantMetadata> items) {
			this.items = new ArrayList<>(items);
			return this;
		}

		/**
		 * @param p a participant, in addition to those given so far
		 * @return this builder
		 */

		public Builder withParticipant(ParticipantMetadata p) {
			items.add(p);

			return this;
		}

		public ParticipantPublicKeys build() {
			IssuerSignatureFactory factory = new IssuerSignatureFactory(provider);

			// not modified after it has been built, so it is safe to read from several threads
			Map<Long, Issuer> keys = new HashMap<>();

			for (ParticipantMetadata p : items) {
				if (p == null) {
					LOGGER.warn("Skipping null participant metadata entry");
					continue;
				}
				if (p.getPid() == null) {
					List<MtbJwkPublic> droppedKeys = p.getMtbPublicKeys();
					LOGGER.warn("Skipping participant '{}' with null pid (dropping {} public key(s))", p.getOrganisationName(),
							droppedKeys != null ? droppedKeys.size() : 0);
					continue;
				}

				List<MtbJwkPublic> mtbPublicKeys = p.getMtbPublicKeys();

				Map<String, IssuerKey> map = new HashMap<>(mtbPublicKeys != null ? mtbPublicKeys.size() * 4 : 0);

				if (mtbPublicKeys != null) {
					for (MtbJwkPublic jwkPublic : mtbPublicKeys) {
						if (jwkPublic == null) {
							LOGGER.warn("Dropping null public key for participant {}", p.getPid());
						} else if (jwkPublic.getKid() == null) {
							LOGGER.warn("Dropping public key with null kid (kty={}) for participant {}", jwkPublic.getKty(), p.getPid());
						} else if (map.put(jwkPublic.getKid(), new IssuerKey(jwkPublic)) != null) {
							LOGGER.warn("Duplicate public key kid '{}' for participant {}; replacing previous key", jwkPublic.getKid(), p.getPid());
						}
					}
				}

				Issuer key = new Issuer(p.getOrganisationName(), p.getPid(), map, factory);

				Issuer previous = keys.put(p.getPid(), key);
				if (previous != null) {
					LOGGER.warn("Duplicate participant metadata for pid {} ('{}'); replacing previous participant with {} public key(s)", p.getPid(),
							p.getOrganisationName(), previous.keys.size());
				}
			}

			return new ParticipantPublicKeys(keys, loadedFromSourceAt, loadedLocallyAt != null ? loadedLocallyAt : Instant.now());
		}
	}

	public static class IssuerKey {

		// created on demand, and visible to all threads when set
		private volatile IssuerPublicKey key;

		// the type of key is not supported, which will not change, so there is no point in trying again
		private volatile boolean unsupported;

		// the key could not be created, which will not change either (the key material and the security provider are the same), so there is no point in
		// trying again
		private volatile UnableToConstructIssuerKeyException failure;

		private final MtbJwkPublic keyMaterial;

		public IssuerKey(MtbJwkPublic keyMaterial) {
			super();
			this.keyMaterial = keyMaterial;
		}

		public IssuerPublicKey getKey() {
			return key;
		}

		public MtbJwkPublic getKeyMaterial() {
			return keyMaterial;
		}

		/**
		 * @return the key id (kid)
		 */

		public String getKeyId() {
			return keyMaterial.getKid();
		}

		public void setKey(IssuerPublicKey key) {
			this.key = key;
		}

		public boolean hasKey() {
			return key != null;
		}

		public boolean isUnsupported() {
			return unsupported;
		}

		public void setUnsupported(boolean unsupported) {
			this.unsupported = unsupported;
		}

		/**
		 * @return why the key could not be created, or null if it has not failed (yet)
		 */

		public UnableToConstructIssuerKeyException getFailure() {
			return failure;
		}

		public void setFailure(UnableToConstructIssuerKeyException failure) {
			this.failure = failure;
		}

		public boolean hasFailure() {
			return failure != null;
		}
	}

	public static class Issuer {

		private final String name;
		private final long pid;
		private final IssuerSignatureFactory factory;

		// not modified after it has been built, so it is safe to read from several threads
		private final Map<String, IssuerKey> keys;

		public Issuer(String name, long pid, Map<String, IssuerKey> map, IssuerSignatureFactory factory) {
			this.name = name;
			this.pid = pid;
			this.keys = map;
			this.factory = factory;
		}

		/**
		 * Get a key, which is created when it is first asked for. Whether it could not be created, or its type is not supported, is remembered, so that this is
		 * only tried once.
		 *
		 * @param id key id
		 * @return the key, or null if the key is unknown, or its type is not supported (see {@linkplain #hasKey(String)})
		 * @throws UnableToConstructIssuerKeyException if the key could not be created (every time it is asked for, with the first failure as the cause)
		 */

		public IssuerPublicKey getKey(String id) throws UnableToConstructIssuerKeyException {
			IssuerKey issuerKey = keys.get(id);
			if (issuerKey == null) {
				return null;
			}

			IssuerPublicKey key = issuerKey.getKey();
			if (key != null || issuerKey.isUnsupported()) {
				return key;
			}

			UnableToConstructIssuerKeyException failure = issuerKey.getFailure();
			if (failure == null) {
				// creating a key has no side effects, and the result is thread safe, so there is no need to prevent several threads from creating one at the
				// same time: all of the keys (and failures) are equivalent
				try {
					key = factory.createIssuerPublicKey(pid, issuerKey.getKeyMaterial());
				} catch (UnableToConstructIssuerKeyException e) {
					failure = e;
					issuerKey.setFailure(e);
				}
			}
			if (failure != null) {
				// a new exception for each caller, with the first failure as the cause
				throw new UnableToConstructIssuerKeyException("Unable to create key " + id + " for participant " + pid, failure);
			}

			if (key != null) {
				issuerKey.setKey(key);
			} else {
				issuerKey.setUnsupported(true);
			}
			return key;
		}

		/**
		 * @param id key id
		 * @return whether the participant has a key with this id, also if the key cannot be used (see {@linkplain #getKey(String)})
		 */

		public boolean hasKey(String id) {
			return keys.containsKey(id);
		}

		/**
		 * @return the ids of the keys of the participant (a copy)
		 */

		public Set<String> getKeyIds() {
			return new HashSet<>(keys.keySet());
		}

		/**
		 * Create the keys of the participant which have not been created yet (otherwise each key is created when it is first used).
		 *
		 * @return the keys which could not be created, empty if none. A key whose type is not supported is not among them, but among
		 *         {@linkplain #getUnsupportedKeys()} afterwards.
		 */

		public List<UnableToConstructIssuerKeyException> createKeys() {
			List<UnableToConstructIssuerKeyException> failures = new ArrayList<>();
			for (String kid : new TreeSet<>(keys.keySet())) {
				try {
					getKey(kid);
				} catch (UnableToConstructIssuerKeyException e) {
					// names the key and the participant
					failures.add(e);
				}
			}
			return failures;
		}

		/**
		 * The keys whose type is not supported. This is found out when a key is created, so call {@linkplain #createKeys()} (or
		 * {@linkplain ParticipantPublicKeys#createKeys()}) first to get all of them.
		 *
		 * @return the keys whose type is not supported, ordered by key id; empty if none (a copy)
		 */

		public List<IssuerKey> getUnsupportedKeys() {
			List<IssuerKey> unsupported = new ArrayList<>();
			for (String kid : new TreeSet<>(keys.keySet())) {
				IssuerKey key = keys.get(kid);
				if (key.isUnsupported()) {
					unsupported.add(key);
				}
			}
			return unsupported;
		}

		public String getName() {
			return name;
		}

		/**
		 * @return the participant id
		 */

		public long getPid() {
			return pid;
		}
	}

	private final Map<Long, Issuer> keys;

	private final Instant loadedFromSourceAt;
	private final Instant loadedLocallyAt;
	// changes without the keys changing, each time the source says that they are still up to date
	private final AtomicReference<Instant> checkedUpToDateAt = new AtomicReference<>();

	public ParticipantPublicKeys(Map<Long, Issuer> keys) {
		this(keys, null, Instant.now());
	}

	/**
	 * Constructor.
	 *
	 * @param keys               the issuers, by participant id
	 * @param loadedFromSourceAt when the keys were loaded from their source, or null if not known
	 * @param loadedLocallyAt    when the keys were built here
	 */

	public ParticipantPublicKeys(Map<Long, Issuer> keys, Instant loadedFromSourceAt, Instant loadedLocallyAt) {
		// a copy, which is not changed, so that it is safe to read from several threads whatever the caller does with the map afterwards
		this.keys = new HashMap<>(keys);
		this.loadedFromSourceAt = loadedFromSourceAt;
		this.loadedLocallyAt = Objects.requireNonNull(loadedLocallyAt, "loadedLocallyAt");
	}

	/**
	 * @return when the keys were loaded from their source (downloaded), or null if not known
	 */

	public Instant getLoadedFromSourceAt() {
		return loadedFromSourceAt;
	}

	/**
	 * @return when the source last said that the keys are still up to date (see {@linkplain #confirmUpToDate(Instant)}), or null if never
	 */

	public Instant getCheckedUpToDateAt() {
		return checkedUpToDateAt.get();
	}

	/**
	 * @return when these keys were built here. This says nothing about whether they are up to date: they may be from a copy which was stored long ago.
	 */

	public Instant getLoadedLocallyAt() {
		return loadedLocallyAt;
	}

	/**
	 * When the keys were last known to be the keys of the source: the later of when they were loaded from it, and when it last said that they are still up to
	 * date.
	 *
	 * @return when the keys were last confirmed to be up to date, or null if never
	 */

	public Instant getConfirmedUpToDateAt() {
		Instant checked = checkedUpToDateAt.get();
		if (loadedFromSourceAt == null) {
			return checked;
		}
		if (checked == null || loadedFromSourceAt.isAfter(checked)) {
			return loadedFromSourceAt;
		}
		return checked;
	}

	/**
	 * Note that the source said that the keys are still up to date, for example because the participant metadata has not been modified, or was downloaded again
	 * and is the same.
	 *
	 * @param checkedAt when the source said so; an earlier time than the latest so far is ignored
	 */

	public void confirmUpToDate(Instant checkedAt) {
		Objects.requireNonNull(checkedAt, "checkedAt");
		checkedUpToDateAt.accumulateAndGet(checkedAt, (current, given) -> current == null || given.isAfter(current) ? given : current);
	}

	/**
	 * @param pid participant id
	 * @param kid key id
	 * @return the key, or null if the participant or key is unknown, or if the type of key is not supported (see
	 *         {@linkplain #hasIssuerPublicKey(long, String)})
	 * @throws UnableToConstructIssuerKeyException if the key is known, but could not be created (a problem with the verifier); this is only tried once, see
	 *                                             {@linkplain Issuer#getKey(String)}
	 */

	public IssuerPublicKey getIssuerPublicKey(long pid, String kid) throws UnableToConstructIssuerKeyException {
		Issuer key = keys.get(pid);
		if (key != null) {
			return key.getKey(kid);
		}
		return null;
	}

	/**
	 * Whether the key is among the keys of the participants. This is also true for a key which cannot be used (not supported), for which
	 * {@linkplain #getIssuerPublicKey(long, String)} returns null: such a key is known, so it is not the same as a key which nobody has heard of.
	 *
	 * @param pid participant id
	 * @param kid key id
	 * @return whether the participant is known, and has a key with this id
	 */

	public boolean hasIssuerPublicKey(long pid, String kid) {
		Issuer key = keys.get(pid);
		return key != null && key.hasKey(kid);
	}

	/**
	 * @return whether there are no keys at all: no participants, or only participants without keys. Such keys were not loaded, or loaded from nothing.
	 */

	public boolean isEmpty() {
		for (Issuer issuer : keys.values()) {
			if (!issuer.keys.isEmpty()) {
				return false;
			}
		}
		return true;
	}

	/**
	 * @return the ids of the participants (a copy)
	 */

	public Set<Long> getParticipantIds() {
		return new HashSet<>(keys.keySet());
	}

	/**
	 * @return the participants, ordered by participant id (a copy)
	 */

	public List<Issuer> getIssuers() {
		List<Issuer> issuers = new ArrayList<>(keys.values());
		issuers.sort(Comparator.comparingLong(Issuer::getPid));
		return issuers;
	}

	/**
	 * Create all of the keys which have not been created yet (otherwise each key is created when it is first used), for example to find keys which cannot be
	 * used before a card needs them.
	 *
	 * @return the number of invalid keys: those which could not be created, and those whose type is not supported; zero if none. See
	 *         {@linkplain Issuer#createKeys()} and {@linkplain Issuer#getUnsupportedKeys()} for which they are.
	 */

	public int createKeys() {
		int invalid = 0;
		for (Issuer issuer : getIssuers()) {
			invalid += issuer.createKeys().size() + issuer.getUnsupportedKeys().size();
		}
		return invalid;
	}

	/**
	 * @param pid participant id
	 * @return the participant, or null if unknown
	 */

	public Issuer getIssuer(long pid) {
		return keys.get(pid);
	}

	public String getName(long pid) {
		Issuer key = keys.get(pid);
		if (key != null) {
			return key.getName();
		}
		return null;
	}

}
