package no.entur.abt.bob.mts7.core;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;

/**
 * Decides who is to blame for a card whose issuer key is not among the issuer public keys. It may be the card, which is forged, or from an issuer which is not
 * trusted ({@linkplain UnknownIssuerKeyInvalidCardMts7Exception}). Or it may be our keys, which may be out of date, for example because the participant
 * metadata could not be updated after the issuer started to use a new key ({@linkplain OutdatedIssuerKeysException}). The card alone does not tell.
 * <p>
 * Whether the keys are up to date is known by whoever keeps them, so the decision is pluggable: see the built-in policies, which can be combined with
 * {@linkplain #and(UnknownIssuerKeyPolicy)}. Implementations must be thread safe.
 */

@FunctionalInterface
public interface UnknownIssuerKeyPolicy {

	/**
	 * Decide who is to blame for a card whose issuer key is not among the keys.
	 *
	 * @param issuerId the issuer id (iid) from the certificate of the card
	 * @param keyId    the key id (kid) from the certificate of the card
	 * @param keys     the issuer public keys
	 * @param now      the current time, given by the caller, so that a policy which goes by time does not keep a clock of its own
	 * @return true if the card is to blame, false if the keys may be out of date
	 */

	boolean isCardToBlame(long issuerId, String keyId, ParticipantPublicKeys keys, Instant now);

	/**
	 * @param other another policy
	 * @return a policy which blames the card only if both this and the other policy do
	 */

	default UnknownIssuerKeyPolicy and(UnknownIssuerKeyPolicy other) {
		Objects.requireNonNull(other, "other");
		return (issuerId, keyId, keys, now) -> isCardToBlame(issuerId, keyId, keys, now) && other.isCardToBlame(issuerId, keyId, keys, now);
	}

	/**
	 * The default policy: the card is to blame, unless no keys are loaded at all ({@linkplain ParticipantPublicKeys#isEmpty()}). A verifier without any keys
	 * cannot tell anything about any card, so it is the one with the problem, for example because it has not loaded its participant metadata yet.
	 *
	 * @return a policy which blames the card if there are keys, and the keys if there are none
	 */

	static UnknownIssuerKeyPolicy blameCardIfKeysLoaded() {
		return (issuerId, keyId, keys, now) -> !keys.isEmpty();
	}

	/**
	 * @return a policy which always blames the card, also when no keys are loaded at all, for keys which are known to be complete
	 */

	static UnknownIssuerKeyPolicy blameCard() {
		return (issuerId, keyId, keys, now) -> true;
	}

	/**
	 * @return a policy which never blames the card, for keys which may well be incomplete
	 */

	static UnknownIssuerKeyPolicy blameKeys() {
		return (issuerId, keyId, keys, now) -> false;
	}

	/**
	 * A policy which blames the card only if the keys were confirmed to be up to date recently enough, for example when the participant metadata was last
	 * downloaded or found unchanged.
	 *
	 * @param maximumAge  how long ago the keys may have been confirmed to be up to date
	 * @param confirmedAt when the keys were last confirmed to be up to date, or null if never
	 * @return the policy
	 */

	static UnknownIssuerKeyPolicy blameCardIfConfirmedWithin(Duration maximumAge, Supplier<Instant> confirmedAt) {
		Objects.requireNonNull(confirmedAt, "confirmedAt");
		return blameCardIfConfirmedWithin(maximumAge, keys -> confirmedAt.get());
	}

	/**
	 * A policy which blames the card only if the keys themselves say that they were confirmed to be up to date recently enough: loaded from their source, or
	 * found to be still up to date (see {@linkplain ParticipantPublicKeys#getConfirmedUpToDateAt()}). Keys which do not say when blame the keys.
	 *
	 * @param maximumAge how long ago the keys may have been confirmed to be up to date
	 * @return the policy
	 */

	static UnknownIssuerKeyPolicy blameCardIfConfirmedWithin(Duration maximumAge) {
		return blameCardIfConfirmedWithin(maximumAge, ParticipantPublicKeys::getConfirmedUpToDateAt);
	}

	/**
	 * A policy which blames the card only if the keys were confirmed to be up to date recently enough.
	 *
	 * @param maximumAge  how long ago the keys may have been confirmed to be up to date
	 * @param confirmedAt when the given keys were last confirmed to be up to date, or null if never
	 * @return the policy
	 */

	static UnknownIssuerKeyPolicy blameCardIfConfirmedWithin(Duration maximumAge, Function<ParticipantPublicKeys, Instant> confirmedAt) {
		Objects.requireNonNull(maximumAge, "maximumAge");
		Objects.requireNonNull(confirmedAt, "confirmedAt");
		if (maximumAge.isNegative()) {
			throw new IllegalArgumentException("Expected a maximum age which is not negative");
		}
		return (issuerId, keyId, keys, now) -> {
			Instant confirmed = confirmedAt.apply(keys);
			// not confirmed.plus(maximumAge), which overflows for a maximum age without a limit
			return confirmed != null && Duration.between(confirmed, now).compareTo(maximumAge) <= 0;
		};
	}
}
