package no.entur.abt.bob.mts7.api;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

public class Mts7CardTest {

	@Test
	public void testCopyHasTheCertificateOfTheCard() {
		Mts7Card card = new Mts7Card();
		card.setIssuerIdentifier("10");
		card.setIssuerKeyIdentifier("10:1");
		card.setNotBefore("20200101T000000Z");
		card.setExpires("20301231T235959Z");

		Mts7Card copy = new Mts7Card(card);

		assertThat(copy.getIssuerIdentifier()).isEqualTo("10");
		assertThat(copy.getIssuerKeyIdentifier()).isEqualTo("10:1");
		assertThat(copy.getNotBefore()).isEqualTo("20200101T000000Z");
		assertThat(copy.getExpires()).isEqualTo("20301231T235959Z");
		assertThat(copy).isEqualTo(card);
		assertThat(copy.hashCode()).isEqualTo(card.hashCode());
	}

	@Test
	public void testCardsWithCertificatesWhichExpireAtDifferentTimesAreNotEqual() {
		Mts7Card card = new Mts7Card();
		card.setExpires("20301231T235959Z");

		Mts7Card other = new Mts7Card();
		other.setExpires("20311231T235959Z");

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
