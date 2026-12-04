package no.entur.abt.bob.mts7.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;

import org.junit.jupiter.api.Test;

public class Mts7CardTest {

	@Test
	public void testCopyHasTheCertificateOfTheCard() {
		Mts7Card card = new Mts7Card();
		card.setIssuerIdentifier("10");
		card.setIssuerKeyIdentifier("10:1");
		card.setNotBefore(Instant.parse("2020-01-01T00:00:00Z"));
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		Mts7Card copy = new Mts7Card(card);

		assertThat(copy.getIssuerIdentifier()).isEqualTo("10");
		assertThat(copy.getIssuerKeyIdentifier()).isEqualTo("10:1");
		assertThat(copy.getNotBefore()).isEqualTo(Instant.parse("2020-01-01T00:00:00Z"));
		assertThat(copy.getExpires()).isEqualTo(Instant.parse("2030-12-31T23:59:59Z"));
		assertThat(copy).isEqualTo(card);
		assertThat(copy.hashCode()).isEqualTo(card.hashCode());
	}

	@Test
	public void testCardsWithCertificatesWhichExpireAtDifferentTimesAreNotEqual() {
		Mts7Card card = new Mts7Card();
		card.setExpires(Instant.parse("2030-12-31T23:59:59Z"));

		Mts7Card other = new Mts7Card();
		other.setExpires(Instant.parse("2031-12-31T23:59:59Z"));

		assertThat(card).isNotEqualTo(other);
	}

	@Test
	public void testCardsFromDifferentIssuerKeysAreNotEqual() {
		Mts7Card card = new Mts7Card();
		card.setIssuerIdentifier("10");
		card.setIssuerKeyIdentifier("10:1");

		Mts7Card other = new Mts7Card();
		other.setIssuerIdentifier("10");
		other.setIssuerKeyIdentifier("10:2");

		assertThat(card).isNotEqualTo(other);
	}

}
