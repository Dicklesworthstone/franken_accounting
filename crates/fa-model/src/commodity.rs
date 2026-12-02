//! Retained non-currency price evidence for one acquisition lot. A quote is an
//! uploader assertion. The quantity and remaining cost come from the lot fold.
use std::num::NonZeroU128;

use fa_money::{Amount, RoundingLaw, SignedRate, UnitId, UnitKind, UnitRegistry};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::{DecodeError, EncodeError, Reader, Writer};

pub const LOT_MARK_LAW: &str = "CommodityLotMark";
pub const RATE_MIME: &str = "application/vnd.frankenaccounting.commodity-rate.v1";
const FORMAT: &[u8] = b"fa:commodity-rate:v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommodityRate {
    pub account: String,
    pub acquisition: VId,
    pub quantity_ordinal: u16,
    pub quantity_unit: UnitId,
    pub currency: UnitId,
    /// Currency units per whole commodity unit, in lowest terms.
    pub price: SignedRate,
    pub as_of: DateDay,
    pub retrieved_at_ns: u64,
    pub source: String,
}

impl CommodityRate {
    pub fn validate(&self, units: &UnitRegistry) -> Result<(), &'static str> {
        if self.account.trim().is_empty()
            || self.account.len() > 64
            || self.source.trim().is_empty()
            || self.source.len() > 128
        {
            return Err("quote needs a 1..64 byte account code and a 1..128 byte source");
        }
        if usize::from(self.quantity_ordinal) >= crate::limits::MAX_LEGS_PER_ENTRY {
            return Err("quantity ordinal exceeds the entry leg bound");
        }
        if !matches!(
            units.get(self.quantity_unit).map(|u| u.kind),
            Some(UnitKind::Commodity)
        ) {
            return Err("quantity_unit must be a registered balanced commodity");
        }
        if !matches!(
            units.get(self.currency).map(|u| u.kind),
            Some(UnitKind::Currency { .. })
        ) {
            return Err("currency must be registered as a currency");
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(FORMAT)
            .str(&self.account)
            .u128(self.acquisition.0)
            .u16(self.quantity_ordinal)
            .u32(self.quantity_unit.0)
            .u32(self.currency.0)
            .i128(self.price.numerator())
            .u128(self.price.denominator().get())
            .i32(self.as_of.0)
            .u64(self.retrieved_at_ns)
            .str(&self.source);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.bytes(32, "commodity.format")? != FORMAT {
            return Err(r.invalid("commodity.format"));
        }
        let account = r.str(64, "commodity.account")?.to_owned();
        let acquisition = VId(r.u128("commodity.acquisition")?);
        let quantity_ordinal = r.u16("commodity.quantity_ordinal")?;
        let quantity_unit = UnitId(r.u32("commodity.quantity_unit")?);
        let currency = UnitId(r.u32("commodity.currency")?);
        let numerator = r.i128("commodity.price.numerator")?;
        let denominator = NonZeroU128::new(r.u128("commodity.price.denominator")?)
            .ok_or_else(|| r.invalid("commodity.price.denominator"))?;
        let price = SignedRate::new(numerator, denominator);
        if (price.numerator(), price.denominator()) != (numerator, denominator) {
            return Err(r.invalid("commodity.price.unreduced"));
        }
        let as_of = DateDay(r.i32("commodity.as_of")?);
        let retrieved_at_ns = r.u64("commodity.retrieved_at_ns")?;
        let source = r.str(128, "commodity.source")?.to_owned();
        r.finish()?;
        Ok(Self {
            account,
            acquisition,
            quantity_ordinal,
            quantity_unit,
            currency,
            price,
            as_of,
            retrieved_at_ns,
            source,
        })
    }

    /// Round once at functional-currency scale and compare with the remaining
    /// acquisition cost. The signed difference is a workpaper value.
    pub fn measure(
        &self,
        quantity: Amount,
        open_cost: Amount,
        units: &UnitRegistry,
    ) -> Result<(Amount, Amount), String> {
        self.validate(units)?;
        if open_cost.unit != self.currency {
            return Err("remaining cost and quote currency differ".into());
        }
        if quantity.unit != self.quantity_unit || quantity.mantissa <= 0 || open_cost.mantissa < 0 {
            return Err("expected positive open quantity in the quoted unit and nonnegative remaining acquisition cost".into());
        }
        let value = quantity
            .convert_signed_rate(self.currency, self.price, RoundingLaw::HalfEven, units)
            .map_err(|error| error.to_string())?;
        let delta = value
            .checked_sub(open_cost)
            .map_err(|error| error.to_string())?;
        Ok((value, delta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_round_trip_checks_direction_sign_scale_and_one_final_rounding() {
        let units = UnitRegistry::embedded().unwrap();
        let kg = units.lookup("KG").unwrap();
        let usd = units.lookup("USD").unwrap();
        let mut rate = CommodityRate {
            account: "1400".into(),
            acquisition: VId(123),
            quantity_ordinal: 0,
            quantity_unit: kg,
            currency: usd,
            price: SignedRate::new(107, NonZeroU128::new(20).unwrap()),
            as_of: DateDay::parse("2026-03-31").unwrap(),
            retrieved_at_ns: 1,
            source: "index".into(),
        };
        let bytes = rate.encode().unwrap();
        assert_eq!(CommodityRate::decode(&bytes).unwrap(), rate);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(CommodityRate::decode(&trailing).is_err());
        assert!(CommodityRate::decode(&bytes[..bytes.len() - 1]).is_err());
        let quantity = Amount::new(kg, 1_500_000);
        let open_cost = Amount::new(usd, 765);
        // 1.5 kg at 5.35 USD/kg gives 8.025 USD, rounded once to 8.02.
        assert_eq!(
            rate.measure(quantity, open_cost, &units).unwrap(),
            (Amount::new(usd, 802), Amount::new(usd, 37))
        );
        rate.price = SignedRate::new(-107, NonZeroU128::new(20).unwrap());
        assert_eq!(
            rate.measure(quantity, open_cost, &units).unwrap(),
            (Amount::new(usd, -802), Amount::new(usd, -1567))
        );
        assert!(rate.measure(Amount::zero(kg), open_cost, &units).is_err());
        assert!(
            rate.measure(Amount::new(usd, 1), open_cost, &units)
                .is_err()
        );
        assert!(rate.measure(quantity, Amount::new(kg, 1), &units).is_err());
    }
}
