//! A shop keeps its books for a year with `fa` alone (fa-r8zg.50).
//!
//! Corner Goods sells mugs: over the counter by card, and to three business
//! customers on account. The bank writes its statements in its own words, pays
//! two days' takings in one sum and clears cheques late. Only the loan and the
//! service charge are entered in the bank's words. A person names the cash
//! behind every other line with the command that the program prints for it.
//! The rules are those of the consulting firm's year: papers never change to
//! fit.

// Cents are written behind the thousands: `6_495_00` is 6,495.00, and
// `6_495_64` is no `i64` suffix with its `i` forgotten.
#![allow(clippy::inconsistent_digit_grouping, clippy::mistyped_literal_suffixes)]

use std::collections::VecDeque;

use fa_cli::json::Json;

use super::bank_feed::Bank;
use super::firm::{
    Firm, day, entry, field, last_day, leg, list, other_leg, period, said, share, usd, word,
};

/// The accounts this firm adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 11] = [
    r#"{"code":"1205","name":"Accounts receivable, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Euro receivable valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1210","name":"Card processor clearing","type":"Asset","unit":"USD","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1310","name":"Mugs, by lot","type":"Asset","unit":"any","parent":"1","roles":["inventory"]}"#,
    r#"{"code":"1319","name":"Mugs, pieces","type":"Equity","unit":"PCS"}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4010","name":"Sales revenue, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4910","name":"Gain or loss on equipment sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"6850","name":"Bad debts","type":"Expense","unit":"USD","parent":"6"}"#,
];

const PARTIES: [(&str, &str, &str); 8] = [
    ("HOTEL", "Customer", "Harbor Hotel"),
    ("CAFE", "Customer", "Blue Door Cafe"),
    ("LISBOA", "Customer", "Hotel Lisboa"),
    ("POTTERY", "Vendor", "Riverside Pottery"),
    ("LANDLORD", "Vendor", "Fifth Street Properties"),
    ("POWER", "Vendor", "City Power and Water"),
    ("PACKING", "Vendor", "Dockside Packaging"),
    ("BANK", "Bank", "First River Bank"),
];

/// Turns a day's takings into a claim on the card processor, with 8.25 percent
/// sales tax on top.
const CARD_SALE_RULE: &str = r#"rule card_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  let tax = net * 825 / 10000 round HalfEven
  debit "1210" net + tax
  credit "4000" net
  credit "2300" tax
}
"#;

/// Mugs sold over the counter at 14.95: each month's days, and how many.
const COUNTER: [&[(u32, i64)]; 12] = [
    &[(11, 150), (18, 163), (25, 120), (31, 171)],
    &[(8, 147), (14, 58), (15, 92), (22, 155), (28, 134)],
    &[(8, 149), (15, 160), (22, 138), (31, 166)],
    &[(15, 312), (30, 298)],
    &[(15, 305), (31, 331)],
    &[(15, 290), (30, 317)],
    &[(15, 268), (31, 259)],
    &[(15, 271), (31, 284)],
    &[(15, 301), (30, 296)],
    &[(15, 318), (31, 307)],
    &[(15, 342), (30, 365)],
    &[(15, 481), (31, 533)],
];

/// Mugs from the pottery. Dates are a month and a day.
struct Delivery {
    came: (usize, u32),
    mugs: i64,
    /// What one mug cost, in cents.
    each: i64,
    paid: (usize, u32),
    /// The cheque, or the transfer.
    by: &'static str,
    /// When the money leaves the bank; the last cheque does so in 2026.
    cleared: Option<(usize, u32)>,
}

const DELIVERIES: [Delivery; 6] = [
    Delivery {
        came: (1, 8),
        mugs: 700,
        each: 6_00,
        paid: (1, 29),
        by: "1001",
        cleared: Some((2, 4)),
    },
    Delivery {
        came: (2, 13),
        mugs: 700,
        each: 6_40,
        paid: (3, 6),
        by: "RP-2",
        cleared: Some((3, 6)),
    },
    Delivery {
        came: (3, 12),
        mugs: 700,
        each: 6_45,
        paid: (4, 8),
        by: "RP-3",
        cleared: Some((4, 8)),
    },
    Delivery {
        came: (4, 4),
        mugs: 2_000,
        each: 6_50,
        paid: (5, 6),
        by: "RP-4",
        cleared: Some((5, 6)),
    },
    Delivery {
        came: (7, 3),
        mugs: 2_000,
        each: 6_55,
        paid: (8, 5),
        by: "RP-5",
        cleared: Some((8, 5)),
    },
    Delivery {
        came: (10, 3),
        mugs: 2_000,
        each: 6_70,
        paid: (12, 30),
        by: "1002",
        cleared: None,
    },
];

/// What the cash book must say at each month's end. These figures and the
/// year's totals below come from a calculation of their own over the papers.
const CASH: [i64; 12] = [
    109_842_18, 116_432_23, 134_942_79, 134_539_79, 127_626_01, 133_969_27, 139_788_83, 131_749_04,
    137_645_25, 143_951_60, 150_779_66, 147_208_51,
];

const DEPOSIT: &str = "MERCHANT DEP 5528840 CORNER GOODS";
const LOAN_PAYMENT: &str = "LOAN PAYMENT 7781";
const SERVICE_CHARGE: &str = "SERVICE CHARGE";

struct Shop {
    firm: Firm,
    bank: Bank,
    /// Mugs in the shop and what each cost, the oldest first.
    shelf: VecDeque<(i64, i64)>,
    /// Takings that the processor pays out next month: the day they were
    /// taken, the day they are paid, and the sum.
    takings: Vec<(String, u32, i64)>,
    /// The pottery's bills in the order of [`DELIVERIES`].
    mugs_bought: Vec<String>,
    hotel: String,
    cafe: String,
    lisboa: String,
    cheque_forms: String,
}

/// The line of a sale of mugs from stock.
fn mugs(pieces: u32, price: &str, tax: &str) -> String {
    format!(
        "qty={pieces} unit_price=\"{price}\" inventory=1310 quantity_unit=PCS \
         quantity_offset=1319 cost_offset=5000 lot_law=FIFO item=mug{tax}"
    )
}

impl Shop {
    fn set_up(&mut self) {
        let firm = &mut self.firm;
        firm.fa(
            "book create --name 'Corner Goods' --base-unit USD --calendar monthly \
             --time-zone UTC --opening-date 2024-01-01",
        );
        firm.fa("chart import --template us-gaap-smb");
        firm.fa("unit add PCS --scale 0 --kind commodity");
        firm.open_accounts(&OWN_ACCOUNTS);
        firm.add_years_and_people(&PARTIES);
        firm.fa(
            "chart lot-policy set --account 1310 --law FIFO --regime US-GAAP --date 2025-01-01 \
             --key mugs",
        );
        firm.route_the_close(&["4700", "4710", "4910", "6850"], "4010");
    }

    fn month(&mut self, m: usize) {
        let code = period(m);
        self.firm.month.clone_from(&code);
        self.firm.open_month(&code);
        if m == 2 {
            // January's electricity was taken back on the first.
            self.firm.moves(&[("6200", -180_00), ("2200", 180_00)]);
        }
        let sales_tax = -self.firm.balance("2300");
        self.rent_and_tax(m, sales_tax);
        self.the_pottery(m);
        match m {
            1 => self.january(),
            2 => self.february(),
            3 => self.march(),
            4 => self
                .firm
                .agent_drafts_a_bill("PACKING", "DP-17", &day(4, 10)),
            // February's service charge was for a box of cheque forms.
            8 => self.firm.restate_february(
                &self.cheque_forms,
                (
                    "WrongAccount",
                    "The bank explains its charge of 28 February: 12.00 for cheque forms\n",
                ),
                &[("6400", 12_00), ("6800", -12_00)],
            ),
            _ => {}
        }
        self.card_takings(m);
        self.counter_sales(m);
        self.month_end(m);
        assert_eq!(self.firm.balance("1010"), CASH[m - 1], "cash after {code}");
        self.firm.ties(&last_day(m));
        self.bank.reconcile(&mut self.firm, m);
        self.firm.close_period(&code);
    }

    /// Enter cash that leaves the bank on `date`: the shop calls it `memo`, and
    /// the bank says it in the words of `line`.
    fn pay_out(
        &mut self,
        name: &str,
        date: &str,
        legs: &[String],
        memo: &str,
        line: (&str, i64),
    ) -> String {
        let (words, cents) = line;
        let cash = said(&leg("credit", "1010", cents), memo);
        let legs: Vec<String> = legs.iter().cloned().chain([cash]).collect();
        let posted = entry(&self.firm.post(name, date, &legs, "BankStatement", ""));
        self.bank.moves(date, words, -cents, &posted);
        posted
    }

    fn rent_and_tax(&mut self, m: usize, sales_tax: i64) {
        let (number, paid_on) = (format!("FS-{m:02}"), day(m, 5));
        let line = r#"amount="1500.00 USD" account=6000 item=rent"#;
        let bill = self.firm.bill("LANDLORD", &number, &day(m, 1), line);
        let paid = self
            .firm
            .pay("LANDLORD", &number, &paid_on, &bill, 1_500_00);
        self.firm.moves(&[("6000", 1_500_00), ("1010", -1_500_00)]);
        let words = "ACH DEBIT FIFTH STREET PROP RENT";
        self.bank.moves(&paid_on, words, -1_500_00, &paid);
        if m > 1 {
            self.pay_out(
                &format!("sales-tax-{m:02}"),
                &day(m, 20),
                &[leg("debit", "2300", sales_tax)],
                "Sales tax for the month before",
                ("STATE REVENUE EFT 88120", sales_tax),
            );
            self.firm
                .moves(&[("2300", sales_tax), ("1010", -sales_tax)]);
            self.firm.met.insert("sales_tax");
        }
    }

    /// Mugs that come this month, bills that are paid, cheques that clear.
    fn the_pottery(&mut self, m: usize) {
        for (index, lot) in (1..).zip(&DELIVERIES) {
            let cost = lot.mugs * lot.each;
            if lot.came.0 == m {
                let pieces = format!("{} PCS", lot.mugs);
                let bill = self.firm.post(
                    &format!("mugs-{index}"),
                    &day(m, lot.came.1),
                    &[
                        other_leg("debit", "1310", &pieces, None),
                        other_leg("credit", "1319", &pieces, None),
                        leg("debit", "1310", cost),
                        other_leg("credit", "2000", &usd(cost), Some("POTTERY")),
                    ],
                    "Invoice",
                    &format!(
                        r#","document":{{"kind":"bill","number":"RP-{index}","party":"POTTERY"}}"#
                    ),
                );
                self.firm.moves(&[("1310", cost), ("2000", -cost)]);
                self.mugs_bought.push(entry(&bill));
                self.shelf.push_back((lot.mugs, lot.each));
            }
            if lot.paid.0 == m {
                let bill = format!("{}:3", self.mugs_bought[index - 1]);
                let date = day(m, lot.paid.1);
                let paid = self.firm.pay("POTTERY", lot.by, &date, &bill, cost);
                self.firm.moves(&[("2000", cost), ("1010", -cost)]);
                self.bank.waits_for(paid, cost);
            }
            if let Some((_, on)) = lot.cleared.filter(|(month, _)| *month == m) {
                let words = if lot.by.starts_with("RP") {
                    "ACH DEBIT RIVERSIDE POTTERY".to_string()
                } else {
                    format!("CHECK {}", lot.by)
                };
                self.bank.clears(&day(m, on), &words);
            }
        }
    }

    /// What `mugs` cost that leave the shelf, the oldest first.
    fn take_mugs(&mut self, mut mugs: i64) -> i64 {
        let mut cost = 0;
        while mugs > 0 {
            let (left, each) = self.shelf.front_mut().expect("a mug on the shelf");
            let taken = mugs.min(*left);
            cost += taken * *each;
            *left -= taken;
            mugs -= taken;
            if *left == 0 {
                self.shelf.pop_front();
            }
        }
        cost
    }

    /// The till's day goes in as an event and the rule posts it. The processor
    /// pays three days later, less 2.9 percent. Monday 17 February is a bank
    /// holiday, so the takings of the 14th and the 15th come together.
    fn card_takings(&mut self, m: usize) {
        for (taken, on, gross) in std::mem::take(&mut self.takings) {
            self.payout(&taken, &day(m, on), gross);
        }
        for &(on, mugs) in COUNTER[m - 1] {
            let firm = &mut self.firm;
            let (date, code) = (day(m, on), format!("TILL-{m:02}{on:02}"));
            let net = mugs * 14_95;
            let tax = share(net, 825, 10_000);
            let gross = net + tax;
            let tape = firm.doc(
                &format!("{code}.txt"),
                "Receipt",
                &format!(
                    "{code} {date}: {mugs} mugs {}, tax {}\n",
                    usd(net),
                    usd(tax)
                ),
            );
            firm.fa(&format!(
                "event record --code {code} --kind sale --occurred-on {date} --evidence {tape} \
                 --resource 'net:{}'",
                usd(net)
            ));
            firm.fa(&format!("rule derive --event {code}"));
            firm.moves(&[("1210", gross), ("4000", -net), ("2300", -tax)]);
            firm.met.insert("rules_that_post_from_events");

            let paid_on = if (m, on) == (2, 14) { 18 } else { on + 3 };
            let last: u32 = last_day(m)[8..].parse().expect("a day");
            if paid_on > last {
                self.takings.push((date, paid_on - last, gross));
            } else {
                self.payout(&date, &day(m, paid_on), gross);
            }
        }
    }

    fn payout(&mut self, taken: &str, date: &str, gross: i64) {
        let fee = share(gross, 29, 1_000);
        let cash = leg("debit", "1010", gross - fee);
        let posted = self.firm.post(
            &format!("payout-{taken}"),
            date,
            &[
                said(&cash, &format!("Card takings of {taken}")),
                leg("debit", "6800", fee),
                leg("credit", "1210", gross),
            ],
            "BankStatement",
            "",
        );
        self.firm
            .moves(&[("1010", gross - fee), ("6800", fee), ("1210", -gross)]);
        self.bank.moves(date, DEPOSIT, gross - fee, &entry(&posted));
    }

    /// The month's mugs leave the stock at once, after those on invoices.
    fn counter_sales(&mut self, m: usize) {
        let sold = COUNTER[m - 1].iter().map(|(_, mugs)| mugs).sum();
        let cost = self.take_mugs(sold);
        let count = self.firm.doc(
            &format!("counted-{m:02}.txt"),
            "Memo",
            &format!("{sold} mugs sold over the counter in month {m}\n"),
        );
        self.firm.fa(&format!(
            "dispose --account 1310 --quantity '{sold} PCS' --quantity-offset 1319 \
             --cost-offset 5000 --date {} --key counter-{m:02} --evidence {count}",
            last_day(m)
        ));
        self.firm.moves(&[("5000", cost), ("1310", -cost)]);
    }

    fn month_end(&mut self, m: usize) {
        // 1,000.00 a month and 7.5 percent a year on what was still owed.
        let owed = -self.firm.balance("2700");
        let interest = share(owed, 75, 12_000);
        self.pay_out(
            &format!("loan-{m:02}"),
            &last_day(m),
            &[
                other_leg("debit", "2700", "1000.00 USD", Some("BANK")),
                leg("debit", "7000", interest),
            ],
            LOAN_PAYMENT,
            (LOAN_PAYMENT, 1_000_00 + interest),
        );
        self.firm.moves(&[
            ("2700", 1_000_00),
            ("7000", interest),
            ("1010", -1_000_00 - interest),
        ]);
        let charge = self.pay_out(
            &format!("service-charge-{m:02}"),
            &last_day(m),
            &[leg("debit", "6800", 12_00)],
            SERVICE_CHARGE,
            (SERVICE_CHARGE, 12_00),
        );
        self.firm.moves(&[("6800", 12_00), ("1010", -12_00)]);
        if m == 2 {
            self.cheque_forms = charge;
        }
        if m <= 2 {
            let memo = self.firm.doc(
                &format!("van-{m:02}.txt"),
                "Workpaper",
                &format!("The van's charge for {}\n", period(m)),
            );
            self.firm.fa(&format!(
                "depreciate --schedule VAN --period {} --key van-{m:02} --evidence D:{memo}",
                period(m)
            ));
            self.firm.moves(&[("6700", 250_00), ("1590", -250_00)]);
        }
        match m {
            1 => self
                .firm
                .accrue(1, "6200", 180_00, "Electricity, meter reading: 180.00"),
            // At 1.08 the 140.00 euro are worth 4.20 more.
            2 => self.firm.revalue(2, 108, 4_20),
            _ => {}
        }
    }

    // ---- January

    fn january(&mut self) {
        let firm = &mut self.firm;
        for (name, on, credit, cents, memo, words) in [
            (
                "capital",
                2,
                leg("credit", "3000", 50_000_00),
                50_000_00,
                "Capital from the owner",
                "WIRE IN OWNER 0102",
            ),
            (
                "loan-draw",
                3,
                other_leg("credit", "2700", "24000.00 USD", Some("BANK")),
                24_000_00,
                "Bank loan paid out",
                "LOAN ADVANCE 7781",
            ),
        ] {
            let cash = said(&leg("debit", "1010", cents), memo);
            let posted = firm.post(name, &day(1, on), &[cash, credit], "Contract", "");
            self.bank.moves(&day(1, on), words, cents, &entry(&posted));
        }
        firm.moves(&[
            ("1010", 74_000_00),
            ("3000", -50_000_00),
            ("2700", -24_000_00),
        ]);

        // The van is paid when it is bought.
        let van = self.pay_out(
            "van",
            &day(1, 7),
            &[leg("debit", "1530", 18_000_00)],
            "Delivery van from Metro Vans",
            ("ACH DEBIT METRO VANS MV31", 18_000_00),
        );
        let firm = &mut self.firm;
        firm.moves(&[("1530", 18_000_00), ("1010", -18_000_00)]);
        firm.fa(&format!(
            "schedule asset create VAN --kind depreciation --acquisition {van} --leg 0 \
             --first-period FY2025-P01 --periods 60 --salvage '3000.00 USD' --expense 6700 \
             --accumulated 1590 --rounding-law HalfEven --date 2025-01-07 --key van-schedule"
        ));

        self.hotel = firm.invoice(
            "HOTEL",
            "CG-501",
            &day(1, 22),
            &mugs(
                30,
                "15.00 USD",
                " tax_amount=\"37.13 USD\" tax_account=2300",
            ),
            "--due-date 2025-02-21 --receivable 1200 --revenue 4000",
        );
        firm.moves(&[("1200", 487_13), ("4000", -450_00), ("2300", -37_13)]);
        let cost = self.take_mugs(30);
        self.firm.moves(&[("5000", cost), ("1310", -cost)]);
    }

    // ---- February

    fn february(&mut self) {
        let line = r#"amount="185.40 USD" account=6200 item=electricity"#;
        let bill = self.firm.bill("POWER", "CP-0201", &day(2, 6), line);
        let paid = self
            .firm
            .pay("POWER", "CP-0201", &day(2, 10), &bill, 185_40);
        self.firm.moves(&[("6200", 185_40), ("1010", -185_40)]);
        self.bank
            .moves(&day(2, 10), "ACH DEBIT CITY POWER 0201", -185_40, &paid);
        self.the_hotel_pays();

        // The cafe takes 20 mugs and the hotel in Lisbon ten, at 14.00 euro
        // and 1.05.
        let to_the_cafe = mugs(
            20,
            "15.00 USD",
            " tax_amount=\"24.75 USD\" tax_account=2300",
        );
        let firm = &mut self.firm;
        self.cafe = firm.invoice(
            "CAFE",
            "CG-502",
            &day(2, 14),
            &to_the_cafe,
            "--receivable 1200 --revenue 4000",
        );
        firm.moves(&[("1200", 324_75), ("4000", -300_00), ("2300", -24_75)]);
        let rate = firm.rate("spot_close", &day(2, 16), 105);
        self.lisboa = firm.invoice(
            "LISBOA",
            "LX-1",
            &day(2, 16),
            &mugs(10, "14.00 EUR", ""),
            &format!("--receivable 1205 --revenue 4010 --fx-rate {rate}"),
        );
        firm.moves(&[("1205", 147_00), ("4010", -147_00)]);

        let copy = firm.doc(
            "invoice-copy.txt",
            "Invoice",
            "Invoice CG-502, paper copy\n",
        );
        let again = format!(
            "invoice --party CAFE --number CG-502 --date 2025-02-14 --receivable 1200 \
             --revenue 4000 --line '{to_the_cafe}' --evidence {copy} --as partner"
        );
        firm.entered_again(&again, "CG-502");
        let cost = self.take_mugs(30);
        self.firm.moves(&[("5000", cost), ("1310", -cost)]);
    }

    /// Three mugs came broken, and the hotel's bank keeps 15.00 of the rest.
    fn the_hotel_pays(&mut self) {
        let (firm, hotel) = (&mut self.firm, &self.hotel);
        firm.invoice(
            "HOTEL",
            "CG-501-C",
            &day(2, 12),
            r#"qty=3 unit_price="15.00 USD" item=mug tax_amount="3.71 USD" tax_account=2300"#,
            &format!("--receivable 1200 --revenue 4500 --credit-against {hotel}:0"),
        );
        firm.moves(&[("4500", 45_00), ("2300", 3_71), ("1200", -48_71)]);
        let paid = firm.collect(
            "HOTEL",
            "WIRE-501",
            &day(2, 19),
            423_42,
            &format!(
                "--receivable 1200 --applies '{hotel}:0=438.42 USD' \
                 --difference 'kind=BankCharge account=6800 amount=\"15.00 USD\"'"
            ),
        );
        firm.moves(&[("1010", 423_42), ("6800", 15_00), ("1200", -438_42)]);
        self.bank
            .moves(&day(2, 19), "WIRE IN HARBOR HOTEL 501", 423_42, &paid);
    }

    // ---- March

    fn march(&mut self) {
        let firm = &mut self.firm;
        // The cafe has closed. It pays 100.00 and the rest is written off.
        let paid = firm.collect(
            "CAFE",
            "WIRE-502",
            &day(3, 12),
            100_00,
            &format!(
                "--receivable 1200 --applies '{}:0=324.75 USD' \
                 --difference 'kind=Writeoff account=6850 amount=\"224.75 USD\"'",
                self.cafe
            ),
        );
        firm.moves(&[("1010", 100_00), ("6850", 224_75), ("1200", -324_75)]);
        self.bank
            .moves(&day(3, 12), "WIRE IN BLUE DOOR FINAL", 100_00, &paid);
        firm.met.insert("returns_and_write_offs");

        // Lisbon pays 140.00 euro, credited at 1.10: 7.00 more than was booked
        // is realized, and the valuation of 4.20 is released.
        let rate = firm.rate("settlement", &day(3, 18), 110);
        let paid = firm.collect(
            "LISBOA",
            "SEPA-1",
            &day(3, 18),
            154_00,
            &format!(
                "--receivable 1205 --applies '{}:0=140.00 EUR' --fx-rate {rate} \
                 --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710",
                self.lisboa
            ),
        );
        firm.moves(&[("1010", 154_00), ("1205", -147_00), ("4710", -7_00)]);
        firm.moves(&[("1206", -4_20), ("4700", 4_20)]);
        self.bank
            .moves(&day(3, 18), "WIRE IN HOTEL LISBOA LX-1", 154_00, &paid);
        firm.met.insert("foreign_receipts_and_revaluation");

        // Bought for 18,000.00; two charges of 250.00 leave 17,500.00; sold
        // for 17,000.00 at a loss of 500.00.
        let receipt = firm.doc(
            "van-sold.txt",
            "Receipt",
            "The van, sold on 20 March 2025 for 17,000.00\n",
        );
        let sold = firm.fa(&format!(
            "asset dispose --schedule VAN --date 2025-03-20 --final-period none \
             --proceeds '17000.00 USD' --proceeds-account 1010 --gain-loss 4910 \
             --key sell-van --evidence D:{receipt}"
        ));
        firm.moves(&[
            ("1530", -18_000_00),
            ("1590", 500_00),
            ("1010", 17_000_00),
            ("4910", 500_00),
        ]);
        self.bank
            .moves(&day(3, 20), "WIRE IN VAN SALE", 17_000_00, &entry(&sold));
    }

    // ---- after December

    /// Where the year's cash came from, by rules that two people approve.
    fn cash_flow(&mut self) {
        let firm = &mut self.firm;
        let mut rules = Vec::new();
        for (activity, accounts) in [
            (
                "operating",
                &[
                    "1200", "1205", "1206", "1210", "1310", "2000", "2200", "2300", "3900", "4000",
                    "4010", "4500", "4700", "4710", "5000", "6000", "6200", "6400", "6700", "6800",
                    "6850", "7000",
                ][..],
            ),
            ("investing", &["1530", "1590", "4910"][..]),
            ("financing", &["2700", "3000"][..]),
        ] {
            rules.extend(
                accounts
                    .iter()
                    .map(|code| format!(r#"{{"account":"{code}","activity":"{activity}"}}"#)),
            );
        }
        firm.file(
            "cash-policy.json",
            &format!(
                r#"{{"name":"shop-cash","cash_accounts":["1010"],"account_rules":[{}]}}"#,
                rules.join(",")
            ),
        );
        let defined = firm.fa(
            "cash-policy define --file cash-policy.json --policy-version 1 --from 2025-01-01 \
             --key shop-cash-1 --plan-out cash-policy.plan",
        );
        let digest = word(&defined, "proposal_digest");
        firm.commit(
            &format!("cash-policy activate --digest {digest} --yes"),
            "cash-policy.plan",
            &digest,
            &["controller", "partner"],
        );
        let Some(printed) = firm.attempt(
            "gl cash-flow --policy-name shop-cash --account 1010 --from 2025-01-01 \
             --to 2025-12-31 --certify",
        ) else {
            return;
        };
        let flow = printed
            .iter()
            .flat_map(|line| list(line, "units"))
            .next()
            .cloned()
            .unwrap_or(Json::Null);
        // Money put in and lent, less twelve repayments; the van bought and
        // sold; all the rest is the shop's own work.
        for (activity, papers) in [
            ("operating", 32_308_51),
            ("investing", -1_000_00),
            ("financing", 62_000_00),
        ] {
            let shown = field(field(&flow, activity), "net").as_str();
            firm.expect(
                shown == Some(&*usd(papers)),
                format!("{activity} cash: papers {}, flow {shown:?}", usd(papers)),
            );
        }
        if let Some(certificate) = printed.last() {
            firm.replay(certificate);
        }
    }

    fn close_the_year(&mut self) {
        self.firm.month = "year-end".to_string();
        self.bank.is_reconciled(&mut self.firm);
        self.cash_flow();
        let firm = &mut self.firm;
        let assets = firm.fa("verify assets");
        firm.expect(
            field(&assets, "tied") == &Json::Bool(true),
            format!("the asset register differs: {}", assets.render()),
        );
        // Income: 115,580.95 of sales, 147.00 of euro sales and 7.00 of
        // exchange gain, less 45.00 returned and 500.00 lost on the van.
        // Costs: mugs 50,289.70, rent 18,000.00, card fees and bank charges
        // 3,501.69, interest 1,387.50, van 500.00, supplies 252.00, bad debt
        // 224.75 and electricity 185.40.
        assert_eq!(firm.income(), 40_848_91);
        // The takings of 31 December are paid out in January 2026.
        assert_eq!(firm.balance("1210"), 8_625_74);
        assert_eq!(self.shelf, [(359, 6_70)]);
        assert_eq!(firm.balance("1310"), 2_405_30);
        assert_eq!(firm.balance("2300"), -1_250_64, "December's sales tax");
        assert_eq!(firm.balance("2700"), -12_000_00);
        assert_eq!((firm.balance("1530"), firm.balance("1590")), (0, 0));
        for receivable in ["1200", "1205", "1206"] {
            assert_eq!(firm.balance(receivable), 0, "{receivable}");
        }
        firm.met.insert("loan_with_interest");
        firm.met.insert("inventory_lots");
        // The audit costs 900.00.
        assert_eq!(firm.close_the_year(900_00, "4010"), 39_948_91);
        firm.attempt("verify registers --fiscal-year 2025");
    }
}

pub(super) fn keep_the_books() {
    let mut shop = Shop {
        firm: Firm::new("shop"),
        bank: Bank::new(
            "FRB-4471",
            53_900_00,
            DEPOSIT,
            &[LOAN_PAYMENT, SERVICE_CHARGE],
        ),
        shelf: VecDeque::new(),
        takings: Vec::new(),
        mugs_bought: Vec::new(),
        hotel: String::new(),
        cafe: String::new(),
        lisboa: String::new(),
        cheque_forms: String::new(),
    };
    shop.set_up();
    let firm = &mut shop.firm;
    firm.migrate_opening_balances(&[
        ("1010", "Operating checking", 20_000_00),
        ("3000", "Common stock", -20_000_00),
    ]);
    firm.load_the_year_before(|month| {
        let sales = 9_000_00 + 50_00 * month;
        vec![
            ("1010", sales - 6_500_00),
            ("5000", 5_000_00),
            ("6000", 1_500_00),
            ("4000", -sales),
        ]
    });
    // 12 x 2,500.00 + 50.00 x (1 + ... + 12), on top of the 20,000.00.
    assert_eq!(firm.balance("3200"), -33_900_00);
    assert_eq!(firm.balance("1010"), 53_900_00);
    firm.activate_rule("card_sale", CARD_SALE_RULE);
    for month in 1..=12 {
        shop.month(month);
    }
    shop.close_the_year();
    let mut firm = shop.firm;
    let income = firm.issue(
        "income-statement",
        "lender",
        &[("net_income", 39_948_91, 33_900_00)],
    );
    let balance_sheet = firm.issue(
        "balance-sheet",
        "lender",
        &[
            ("equity", 143_848_91, 53_900_00),
            ("unclosed_earnings", 0, 0),
            ("balance_check", 0, 0),
        ],
    );
    firm.audit();
    let certificates: Vec<(&str, &str)> = [
        ("income-statement", income.as_deref()),
        ("balance-sheet", balance_sheet.as_deref()),
    ]
    .into_iter()
    .filter_map(|(name, certificate)| Some((name, certificate?)))
    .collect();
    firm.prove(&certificates);
    firm.finish(&[
        "accruals_that_reverse",
        "asset_bought_depreciated_sold",
        "audit_procedures_and_offline_bundle",
        "comparative_annual_statements_issued",
        "prior_year_summaries",
    ]);
}
