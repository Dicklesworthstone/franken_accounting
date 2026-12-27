//! A charity keeps its books for a year with `fa` alone (fa-r8zg.50).
//!
//! Lantern Trust has two funds in one bank account: GEN may be spent on
//! anything, SCHOL only on scholarships and the office that awards them. Every
//! posting names its fund, and every month each fund's own balances are held
//! against its papers. Donors give money, shares and a grant in euro; one card
//! payout, one payroll and one correction concern both funds at once. In
//! November the trust founds a company in Germany and reports as a group. The
//! rules are those of the consulting firm's year: papers never change to fit.

// Cents are written behind the thousands: `6_495_00` is 6,495.00, and
// `6_495_64` is no `i64` suffix with its `i` forgotten.
#![allow(clippy::inconsistent_digit_grouping, clippy::mistyped_literal_suffixes)]

use super::bank_feed::Bank;
use super::firm::{
    Firm, day, entry, field, last_day, leg, list, other_leg, period, said, share, usd, word,
};

/// The accounts this charity adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 15] = [
    r#"{"code":"1205","name":"Grants receivable, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Euro grant valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1210","name":"Card processor clearing","type":"Asset","unit":"USD","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1410","name":"Donated shares, by lot","type":"Asset","unit":"any","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1419","name":"Donated shares, number","type":"Equity","unit":"SHARE"}"#,
    r#"{"code":"1550","name":"Investment in Laterne GmbH","type":"Asset","unit":"USD","parent":"1"}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4010","name":"Grants, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4020","name":"Gifts and grants","type":"Revenue","unit":"USD","parent":"4"}"#,
    r#"{"code":"4030","name":"Released from restriction","type":"Revenue","unit":"USD","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4910","name":"Gain or loss on shares sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"6050","name":"Scholarships paid","type":"Expense","unit":"USD","parent":"6"}"#,
    r#"{"code":"9010","name":"Volunteer hours","type":"Statistical","unit":"HOUR"}"#,
];

const PARTIES: [(&str, &str, &str); 6] = [
    ("STIFTUNG", "Customer", "Rheinische Stiftung"),
    ("LANDLORD", "Vendor", "Fifth Street Properties"),
    ("PAPERS", "Vendor", "Quill Office Supply"),
    ("BANK", "Bank", "First River Bank"),
    ("EMP-A", "Employee", "Ada Orr"),
    ("EMP-B", "Employee", "Ben Ito"),
];

/// Nothing is posted to these accounts without a fund.
const BY_FUND: [&str; 25] = [
    "1010", "1205", "1206", "1210", "1410", "1419", "1550", "2000", "2200", "2700", "3200", "4010",
    "4020", "4030", "4700", "4710", "4910", "6000", "6050", "6100", "6400", "6500", "6800", "7000",
    "9010",
];

/// Where the trust's accounts stand in the group's report.
const TRUST_IN_THE_GROUP: [(&str, &str); 23] = [
    ("1010", "1000"),
    ("1205", "1200"),
    ("1206", "1200"),
    ("1210", "1200"),
    ("1410", "1200"),
    ("1550", "1500"),
    ("2000", "2000"),
    ("2200", "2000"),
    ("2700", "2000"),
    ("3200", "3100"),
    ("3900", "3300"),
    ("4010", "4000"),
    ("4020", "4000"),
    ("4030", "4000"),
    ("4700", "4000"),
    ("4710", "4000"),
    ("4910", "4000"),
    ("6000", "5000"),
    ("6050", "5000"),
    ("6100", "5000"),
    ("6400", "5000"),
    ("6800", "5000"),
    ("7000", "5000"),
];

const GROUP_CHART: &str = r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1200","name":"Receivables and other","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2000","name":"Payables and loans","type":"Liability","unit":"USD"},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Net assets","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3300","name":"Translation adjustment","type":"Equity","unit":"USD"},
{"code":"4000","name":"Income","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"}]}"#;

const COMPANY_CHART: &str = r#"{"accounts":[
{"code":"1000","name":"Bankguthaben","type":"Asset","unit":"EUR","roles":["cash"]},
{"code":"3000","name":"Stammkapital","type":"Equity","unit":"EUR","roles":["contributed_capital"]},
{"code":"3100","name":"Gewinnvortrag","type":"Equity","unit":"EUR","roles":["retained_earnings"]},
{"code":"4000","name":"Umsatz","type":"Revenue","unit":"EUR"},
{"code":"5000","name":"Aufwand","type":"Expense","unit":"EUR"}]}"#;

/// What each fund holds in cash at each month's end, GEN first. These figures
/// and the totals below come from a calculation of their own over the papers.
const CASH: [(i64, i64); 12] = [
    (81_126_92, 53_355_00),
    (80_738_40, 56_915_00),
    (77_406_94, 57_080_00),
    (74_387_55, 54_450_00),
    (71_380_23, 51_825_00),
    (68_384_97, 49_205_00),
    (65_401_77, 46_590_00),
    (62_475_64, 43_935_00),
    (59_516_58, 37_330_00),
    (56_569_58, 34_730_00),
    (48_234_64, 32_135_00),
    (45_311_77, 29_545_00),
];

const PAYOUT: &str = "STRIPE TRANSFER LANTERN TRUST";
const LOAN_PAYMENT: &str = "LOAN PAYMENT 9002";
const RENT: &str = r#"amount="1200.00 USD" account=6000 item=rent"#;

struct Charity {
    firm: Firm,
    bank: Bank,
    /// Last month's rent bill, still to be paid.
    rent: String,
    grant: String,
    transfer_fee: String,
    /// The euro rate of the day the company was founded, in its own book.
    founded_at: String,
    /// The months already consolidated, as the next one names them.
    group_history: Vec<String>,
}

impl Charity {
    fn set_up(&mut self) {
        let firm = &mut self.firm;
        firm.fa(
            "book create --name 'Lantern Trust' --base-unit USD --calendar monthly \
             --time-zone UTC --entity 'TRUST:Lantern Trust' --opening-date 2024-01-01",
        );
        firm.fa("chart import --template us-gaap-smb");
        firm.open_accounts(&OWN_ACCOUNTS);
        firm.add_years_and_people(&PARTIES);
        firm.fa("dimension add fund GEN --name 'General fund'");
        firm.fa("dimension add fund SCHOL --name 'Scholarship fund, restricted'");
        for account in BY_FUND {
            firm.fa(&format!("dimension require fund {account}"));
        }
        firm.fa(
            "chart lot-policy set --account 1410 --law FIFO --regime US-GAAP --date 2025-01-01 \
             --key shares",
        );
        firm.route_the_close(&["4020", "4030", "4700", "4710", "4910", "6050"], "4010");
        firm.by_fund = true;
        firm.owner = "GEN";
    }

    fn month(&mut self, m: usize) {
        let code = period(m);
        self.firm.month.clone_from(&code);
        self.firm.open_month(&code);
        if m == 2 {
            // January's interest was taken back on the first.
            self.firm.moves(&[("7000", -100_00), ("2200", 100_00)]);
        }
        self.rent_and_loan(m);
        match m {
            1 => self.january(),
            2 => self.february(),
            3 => self.march(),
            4 => self.firm.agent_drafts_a_bill("PAPERS", "Q-81", &day(4, 10)),
            6 => self.bank.clears(&day(6, 10), "CHECK 2001"),
            // The fee of February was for a transfer to a scholar. No account
            // of the trust changes by it, but both funds do.
            8 => {
                self.firm.restate_february(
                    &self.transfer_fee,
                    (
                        "DataEntryError",
                        "The bank explains its fee of 20 February: the transfer paid a scholarship\n",
                    ),
                    &[
                        ("SCHOL:6800", 45_00),
                        ("6800", -45_00),
                        ("1010", 45_00),
                        ("SCHOL:1010", -45_00),
                    ],
                );
                // The cheque of March has cleared in June, but it was still out
                // when March, April and May ended.
                self.bank.close_again(&mut self.firm, 2);
            }
            9 => self.scholarships(&day(9, 19), "WIRE OUT SCHOLARS AUTUMN"),
            11 => self.the_company(),
            _ => {}
        }
        self.card_gifts(m);
        self.payroll_and_volunteers(m);
        match m {
            1 => {
                // At 1.06 the 10,000.00 euro are worth 200.00 more.
                self.firm.of("SCHOL", |fund| fund.revalue(1, 106, 200_00));
                let why = "6 percent on 20,000.00 for one month: 100.00";
                self.firm.accrue(1, "7000", 100_00, why);
            }
            12 => {
                let why = "6 percent on 14,500.00 for one month: 72.50";
                self.firm.accrue(12, "7000", 72_50, why);
            }
            _ => {}
        }
        let (general, scholarship) = CASH[m - 1];
        for (fund, papers) in [("GEN", general), ("SCHOL", scholarship)] {
            assert_eq!(self.firm.held(fund, "1010"), papers, "{fund} after {code}");
        }
        self.firm.ties(&last_day(m));
        self.bank.reconcile(&mut self.firm, m);
        self.firm.close_period(&code);
        match m {
            // The German company earned 900.00 euro at 1.09 on average, and
            // its 5,900.00 euro are worth 1.10 each.
            11 => self.consolidate(
                11,
                (110, 109),
                [3_296_00, 7_344_94, 89_859_64, 16_440_00],
                109_00,
            ),
            // It spent 400.00 euro at 1.11 and keeps 5,500.00 at 1.12.
            12 => self.consolidate(
                12,
                (112, 111),
                [2_330_00, 7_859_37, 84_016_77, 16_012_50],
                223_00,
            ),
            _ => {}
        }
    }

    fn banked(&mut self, name: &str, date: &str, legs: &[(&str, i64)], words: &str) -> String {
        self.bank.enters(&mut self.firm, name, date, legs, words)
    }

    /// The rent is billed on the 15th and paid on the 3rd of the next month.
    /// From February the loan takes 500.00 and 6 percent a year on the 5th.
    fn rent_and_loan(&mut self, m: usize) {
        let firm = &mut self.firm;
        if m > 1 {
            let (number, date) = (format!("FS-{:02}", m - 1), day(m, 3));
            let paid = firm.pay("LANDLORD", &number, &date, &self.rent, 1_200_00);
            firm.moves(&[("2000", 1_200_00), ("1010", -1_200_00)]);
            let words = "ACH DEBIT FIFTH STREET PROP RENT";
            self.bank.moves(&date, words, -1_200_00, &paid);

            let interest = share(-firm.balance("2700"), 6, 1_200);
            let date = day(m, 5);
            let paid = firm.post(
                &format!("loan-{m:02}"),
                &date,
                &[
                    other_leg("debit", "2700", "500.00 USD", Some("BANK")),
                    leg("debit", "7000", interest),
                    said(&leg("credit", "1010", 500_00 + interest), LOAN_PAYMENT),
                ],
                "BankStatement",
                "",
            );
            firm.moves(&[
                ("2700", 500_00),
                ("7000", interest),
                ("1010", -500_00 - interest),
            ]);
            self.bank
                .moves(&date, LOAN_PAYMENT, -500_00 - interest, &entry(&paid));
        }
        let number = format!("FS-{m:02}");
        self.rent = firm.bill("LANDLORD", &number, &day(m, 15), RENT);
        firm.moves(&[("6000", 1_200_00), ("2000", -1_200_00)]);
    }

    /// Gifts by card on two days, for both funds, arrive in one payout. The
    /// processor keeps 2.9 percent and 0.30, which the general fund bears.
    fn card_gifts(&mut self, m: usize) {
        let month = i64::try_from(m).expect("a month");
        let first = 1_200_00 + 10_00 * month;
        let (free, tied) = (600_00, 350_00 + 5_00 * month);
        self.firm.enter(
            &format!("cards-{m:02}12"),
            &day(m, 12),
            "Receipt",
            &[("1210", first), ("4020", -first)],
        );
        self.firm.enter(
            &format!("cards-{m:02}19"),
            &day(m, 19),
            "Receipt",
            &[
                ("1210", free),
                ("4020", -free),
                ("SCHOL:1210", tied),
                ("SCHOL:4020", -tied),
            ],
        );
        let fee = share(first + free + tied, 29, 1_000) + 30;
        self.banked(
            &format!("payout-{m:02}"),
            &day(m, 21),
            &[
                ("1010", first + free - fee),
                ("6800", fee),
                ("1210", -first - free),
                ("SCHOL:1010", tied),
                ("SCHOL:1210", -tied),
            ],
            PAYOUT,
        );
    }

    /// Two people on one salary, one paid by each fund, in a single transfer.
    /// The volunteers' hours are counted for the scholarship fund.
    fn payroll_and_volunteers(&mut self, m: usize) {
        let (firm, date) = (&mut self.firm, day(m, 28));
        let salary = |who| other_leg("debit", "6100", "3000.00 USD", Some(who));
        let cash = leg("credit", "1010", 3_000_00);
        let legs = [
            salary("EMP-A"),
            cash.clone(),
            firm.owned(&salary("EMP-B"), "SCHOL"),
            firm.owned(&cash, "SCHOL"),
        ];
        let paid = firm.post(&format!("payroll-{m:02}"), &date, &legs, "Spreadsheet", "");
        firm.moves(&[
            ("6100", 3_000_00),
            ("1010", -3_000_00),
            ("SCHOL:6100", 3_000_00),
            ("SCHOL:1010", -3_000_00),
        ]);
        firm.met.insert("payroll_equal_salaries");
        self.bank
            .moves(&date, "ACH PAYROLL LANTERN", -6_000_00, &entry(&paid));

        let hours = other_leg("debit", "9010", "64.25 HOUR", None);
        let hours = [firm.owned(&hours, "SCHOL")];
        firm.post(
            &format!("volunteers-{m:02}"),
            &date,
            &hours,
            "Spreadsheet",
            "",
        );
        firm.shows_hours(m, 64_25);
    }

    // ---- January

    fn january(&mut self) {
        self.banked(
            "gift",
            &day(1, 2),
            &[("1010", 10_000_00), ("4020", -10_000_00)],
            "WIRE IN A FRIEND 0102",
        );
        let firm = &mut self.firm;
        let drawn = firm.post(
            "loan-draw",
            &day(1, 2),
            &[
                leg("debit", "1010", 20_000_00),
                other_leg("credit", "2700", "20000.00 USD", Some("BANK")),
            ],
            "Contract",
            "",
        );
        firm.moves(&[("1010", 20_000_00), ("2700", -20_000_00)]);
        self.bank
            .moves(&day(1, 2), "LOAN ADVANCE 9002", 20_000_00, &entry(&drawn));
        self.shares_given("GEN", &day(1, 6), 100, 5_000_00);
        self.no_posting_without_a_fund();

        let firm = &mut self.firm;
        let rate = firm.rate("spot_close", &day(1, 10), 104);
        self.grant = firm.of("SCHOL", |fund| {
            fund.moves(&[("1205", 10_400_00), ("4010", -10_400_00)]);
            fund.invoice(
                "STIFTUNG",
                "RS-1",
                &day(1, 10),
                r#"qty=1 unit_price="10000.00 EUR" item=grant"#,
                &format!("--receivable 1205 --revenue 4010 --fx-rate {rate}"),
            )
        });
    }

    fn shares_given(&mut self, fund: &'static str, date: &str, pieces: u32, worth: i64) {
        let number = format!("{pieces} SHARE");
        self.firm.of(fund, |fund| {
            fund.post(
                &format!("shares-{pieces}"),
                date,
                &[
                    other_leg("debit", "1410", &number, None),
                    other_leg("credit", "1419", &number, None),
                    leg("debit", "1410", worth),
                    leg("credit", "4020", worth),
                ],
                "Contract",
                "",
            );
            fund.moves(&[("1410", worth), ("4020", -worth)]);
        });
    }

    fn no_posting_without_a_fund(&mut self) {
        let firm = &mut self.firm;
        let paper = firm.doc("stamps.txt", "Receipt", "Stamps, 10.00\n");
        for (fund, code, refusal) in [("", 3, "FA-REF-005"), ("NOPE", 2, "FA-REF-100")] {
            let legs = [leg("debit", "6400", 10_00), leg("credit", "1010", 10_00)];
            let legs = legs.map(|leg| firm.owned(&leg, fund)).join(",");
            firm.file(
                "stamps.json",
                &format!(
                    r#"{{"effective_date":"2025-01-07","idempotency_key":"stamps","legs":[{legs}]}}"#
                ),
            );
            let post = format!("post --intent stamps.json --evidence {paper}");
            firm.refused(code, refusal, &post);
        }
    }

    // ---- February

    fn february(&mut self) {
        let firm = &mut self.firm;
        let copy = firm.doc(
            "rent-copy.txt",
            "Invoice",
            "Fifth Street FS-02, paper copy\n",
        );
        let again = format!(
            "bill --party LANDLORD --number fs-02 --date 2025-02-15 --payable 2000 \
             --line '{RENT}' --evidence {copy} --dimension fund=GEN --as partner"
        );
        firm.entered_again(&again, "FS-02");

        let (rate, grant) = (firm.rate("settlement", &day(2, 12), 107), &self.grant);
        let paid = firm.of("SCHOL", |fund| {
            // 10,700.00 for what was booked at 10,400.00: 300.00 is realized,
            // and the 200.00 of valuation so far is released.
            fund.moves(&[
                ("1010", 10_700_00),
                ("1205", -10_400_00),
                ("4710", -300_00),
                ("1206", -200_00),
                ("4700", 200_00),
            ]);
            fund.collect(
                "STIFTUNG",
                "SEPA-7",
                &day(2, 12),
                10_700_00,
                &format!(
                    "--receivable 1205 --applies '{grant}:0=10000.00 EUR' --fx-rate {rate} \
                     --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710"
                ),
            )
        });
        self.bank
            .moves(&day(2, 12), "WIRE IN RHEINISCHE STIFTUNG", 10_700_00, &paid);
        self.firm.met.insert("foreign_receipts_and_revaluation");

        self.shares_given("SCHOL", &day(2, 14), 50, 3_000_00);
        self.shares_sold("GEN", &day(2, 18), (40, 2_000_00), 2_200_00);
        self.no_sale_from_another_fund();
        self.scholarships(&day(2, 20), "WIRE OUT SCHOLARS SPRING");
        self.transfer_fee = self.banked(
            "transfer-fee",
            &day(2, 20),
            &[("6800", 45_00), ("1010", -45_00)],
            "WIRE TRANSFER FEE",
        );
        // Money of the scholarship fund that its purpose has set free. The bank
        // sees nothing of it.
        self.firm.enter(
            "release",
            &last_day(2),
            "Memo",
            &[
                ("SCHOL:4030", 500_00),
                ("SCHOL:1010", -500_00),
                ("1010", 500_00),
                ("4030", -500_00),
            ],
        );
        self.firm.met.insert("funds_and_grants");
    }

    /// The broker sells `pieces` shares of one fund that cost `cost`.
    fn shares_sold(
        &mut self,
        fund: &'static str,
        date: &str,
        (pieces, cost): (u32, i64),
        proceeds: i64,
    ) {
        let name = format!("sale-{pieces}");
        let paper = self.firm.doc(
            &format!("{name}-broker.txt"),
            "Confirmation",
            &format!("Sold {pieces} shares for {}\n", usd(proceeds)),
        );
        self.firm.fa(&format!(
            "dispose --account 1410 --quantity '{pieces} SHARE' --quantity-offset 1419 \
             --cost-offset 4910 --date {date} --key {name} --evidence {paper} \
             --dimension fund:{fund}"
        ));
        let [cash, result, shares] = ["1010", "4910", "1410"].map(|code| format!("{fund}:{code}"));
        self.firm
            .moves(&[(result.as_str(), cost), (shares.as_str(), -cost)]);
        self.banked(
            &format!("{name}-cash"),
            date,
            &[(cash.as_str(), proceeds), (result.as_str(), -proceeds)],
            "WIRE IN HUDSON BROKERAGE",
        );
        self.firm.met.insert("inventory_lots");
    }

    /// The scholarship fund has 50 shares. Its own are not sold for another
    /// fund, and nobody sells what no fund is named for.
    fn no_sale_from_another_fund(&mut self) {
        let firm = &mut self.firm;
        let paper = firm.doc("sale-refused.txt", "Confirmation", "Sold shares\n");
        for (pieces, fund) in [(5, ""), (70, " --dimension fund:SCHOL")] {
            let sale = format!(
                "dispose --account 1410 --quantity '{pieces} SHARE' --quantity-offset 1419 \
                 --cost-offset 4910 --date 2025-02-19 --key refused-{pieces} \
                 --evidence {paper}{fund}"
            );
            firm.refused(3, "FA-REF-071", &sale);
        }
    }

    fn scholarships(&mut self, date: &str, words: &str) {
        self.banked(
            &format!("scholarships-{date}"),
            date,
            &[("SCHOL:6050", 4_000_00), ("SCHOL:1010", -4_000_00)],
            words,
        );
    }

    // ---- March and November

    fn march(&mut self) {
        self.shares_sold("SCHOL", &day(3, 10), (50, 3_000_00), 2_900_00);

        // The supplier waits until June before it takes the cheque to the bank.
        let firm = &mut self.firm;
        let line = r#"amount="400.00 USD" account=6400 item=supplies"#;
        let bill = firm.bill("PAPERS", "Q-77", &day(3, 12), line);
        firm.moves(&[("6400", 400_00), ("2000", -400_00)]);
        let paid = firm.pay("PAPERS", "2001", &day(3, 28), &bill, 400_00);
        firm.moves(&[("2000", 400_00), ("1010", -400_00)]);
        self.bank.waits_for(paid, 400_00);
        // A quarter of it was for the scholarship office.
        firm.enter(
            "supplies-shared",
            &last_day(3),
            "Memo",
            &[
                ("SCHOL:6400", 100_00),
                ("SCHOL:1010", -100_00),
                ("1010", 100_00),
                ("6400", -100_00),
            ],
        );
    }

    /// Laterne GmbH gets 5,000.00 euro at 1.08 and keeps a book of its own. A
    /// third book holds the group.
    fn the_company(&mut self) {
        self.banked(
            "laterne-founded",
            &day(11, 3),
            &[("1550", 5_400_00), ("1010", -5_400_00)],
            "WIRE OUT LATERNE GMBH",
        );
        let firm = &mut self.firm;
        firm.file("company-chart.json", COMPANY_CHART);
        firm.file("group-chart.json", GROUP_CHART);
        self.founded_at = firm.in_book("gmbh", |company| {
            company.fa(
                "book create --name 'Laterne GmbH' --base-unit EUR --calendar monthly \
                 --entity 'LG:Laterne GmbH'",
            );
            company.fa("chart import company-chart.json");
            company.fa("period create --fiscal-year 2025");
            company.owner = "LG";
            for month in [11, 12] {
                company.fa(&format!("period open {}", period(month)));
            }
            for (name, date, [debit, credit], euro) in [
                ("capital", day(11, 3), ["1000", "3000"], "5000.00 EUR"),
                ("sales", day(11, 20), ["1000", "4000"], "900.00 EUR"),
                ("costs", day(12, 10), ["5000", "1000"], "400.00 EUR"),
            ] {
                let legs = [
                    other_leg("debit", debit, euro, None),
                    other_leg("credit", credit, euro, None),
                ];
                company.post(&format!("gmbh-{name}"), &date, &legs, "BankStatement", "");
            }
            company.rate("spot_close", &day(11, 3), 108)
        });
        firm.in_book("group", |group| {
            group.fa(
                "book create --name 'Lantern group' --base-unit USD --calendar monthly \
                 --entity 'P:Lantern Trust' --entity 'S:Laterne GmbH'",
            );
            group.fa("chart import group-chart.json");
            group.fa("period create --fiscal-year 2025");
            for month in [11, 12] {
                group.fa(&format!("period open {}", period(month)));
            }
            group.fa(
                "party relate P S --kind owns --basis equity_voting --valid-from 2025-11-03 \
                 --pct 10000/10000",
            );
        });
    }

    /// The month of the trust and its company in dollars: revenue, expenses,
    /// assets and debts, and the translation difference so far.
    fn consolidate(
        &mut self,
        m: usize,
        (closing, average): (u32, u32),
        papers: [i64; 4],
        difference: i64,
    ) {
        let (firm, code) = (&mut self.firm, period(m));
        let trust_at = firm.head();
        let (closing, average, company_at) = firm.in_book("gmbh", |company| {
            (
                company.rate("period_close", &last_day(m), closing),
                company.rate("period_average", &last_day(m), average),
                company.head(),
            )
        });
        let accounts = TRUST_IN_THE_GROUP.map(|(own, group)| format!(r#""{own}":"{group}""#));
        let founded_at = &self.founded_at;
        let members = format!(
            r#"[{{"entity":"P","book":"book","period":"{code}","known_at":{trust_at},"mapping_version":1,"accounts":{{{}}}}},{{"entity":"S","book":"gmbh","period":"{code}","known_at":{company_at},"mapping_version":1,"accounts":{{"1000":"1000","3000":"3000","3100":"3100","4000":"4000","5000":"5000"}},"translation":{{"cta_account":"3300","historical_rates":["{founded_at}"],"closing_rate":"{closing}","average_rate":"{average}"}}}}]"#,
            accounts.join(",")
        );
        let history = if self.group_history.is_empty() {
            String::new()
        } else {
            format!(r#","history":[{}]"#, self.group_history.join(","))
        };
        let input = format!("members-{m:02}.json");
        firm.file(&input, &format!(r#"{{"members":{members}{history}}}"#));
        let group_at = firm.in_book("group", |group| {
            let command = format!("consolidate --period {code} --input {input}");
            if let Some(printed) = group.group_shows(&command, papers) {
                let translated = list(&printed[0], "member_translations").first();
                let shown = translated
                    .map(|company| word(field(company, "cta"), "ending_cumulative_cta_credit"));
                group.expect(
                    shown == Some(usd(difference)),
                    format!("translation: papers {}, group {shown:?}", usd(difference)),
                );
                group.met.insert("foreign_subsidiary_consolidated");
            }
            group.head()
        });
        self.group_history.push(format!(
            r#"{{"period":"{code}","known_at":{group_at},"members":{members}}}"#
        ));
    }

    // ---- after December

    fn close_the_year(&mut self) {
        self.firm.month = "year-end".to_string();
        self.bank.is_reconciled(&mut self.firm);
        // Income: gifts 44,970.00, the euro grant 10,700.00 and 100.00 on
        // shares sold. Costs: salaries 72,000.00, rent 14,400.00, scholarships
        // 8,000.00, interest 1,035.00, card and bank fees 830.73, supplies
        // 640.00.
        assert_eq!(self.firm.income(), -41_135_73);
        for (account, papers) in [
            ("1010", 74_856_77),
            ("1205", 0),
            ("1206", 0),
            ("1210", 0),
            ("1410", 3_000_00),
            ("1550", 5_400_00),
            ("2000", -1_440_00),
            ("2200", -72_50),
            ("2700", -14_500_00),
        ] {
            assert_eq!(self.firm.balance(account), papers, "{account}");
        }
        // The 60 shares that are left belong to the general fund.
        assert_eq!(self.firm.held("GEN", "1410"), 3_000_00);
        let firm = &mut self.firm;
        firm.met.insert("loan_with_interest");
        // The audit costs 900.00, and the general fund pays it.
        assert_eq!(firm.close_the_year(900_00, "4010"), -42_035_73);
        firm.attempt("verify registers --fiscal-year 2025");
    }
}

pub(super) fn keep_the_books() {
    let mut charity = Charity {
        firm: Firm::new("charity"),
        bank: Bank::new("FRB-9002", 108_380_00, PAYOUT, &[LOAN_PAYMENT]),
        rent: String::new(),
        grant: String::new(),
        transfer_fee: String::new(),
        founded_at: String::new(),
        group_history: Vec::new(),
    };
    charity.set_up();
    let firm = &mut charity.firm;
    firm.migrate_opening_balances(&[
        ("1010", "Checking for general use", 30_000_00),
        ("SCHOL:1010", "Checking for scholarships", 50_000_00),
        ("3200", "Net assets for general use", -30_000_00),
        ("SCHOL:3200", "Net assets for scholarships", -50_000_00),
    ]);
    firm.load_the_year_before(|month| {
        let gifts = 8_000_00 + 10_00 * month;
        vec![
            ("1010", gifts - 6_200_00),
            ("6100", 5_000_00),
            ("6000", 1_200_00),
            ("4020", -gifts),
            ("SCHOL:1010", 500_00),
            ("SCHOL:6050", 2_500_00),
            ("SCHOL:4020", -3_000_00),
        ]
    });
    // 12 x 2,300.00 + 10.00 x (1 + ... + 12), on top of the 80,000.00.
    assert_eq!(firm.balance("3200"), -108_380_00);
    assert_eq!(firm.balance("1010"), 108_380_00);
    for month in 1..=12 {
        charity.month(month);
    }
    charity.close_the_year();
    let mut firm = charity.firm;
    let income = firm.issue(
        "income-statement",
        "board",
        &[("net_income", -42_035_73, 28_380_00)],
    );
    let balance_sheet = firm.issue(
        "balance-sheet",
        "board",
        &[
            ("equity", 66_344_27, 108_380_00),
            ("unclosed_earnings", 0, 0),
            ("balance_check", 0, 0),
        ],
    );
    // The board also gets each fund's own balances.
    let general = firm.report_of_fund("GEN");
    let scholarship = firm.report_of_fund("SCHOL");
    firm.audit();
    let certificates: Vec<(&str, &str)> = [
        ("income-statement", income.as_deref()),
        ("balance-sheet", balance_sheet.as_deref()),
        ("general-fund", general.as_deref()),
        ("scholarship-fund", scholarship.as_deref()),
    ]
    .into_iter()
    .filter_map(|(name, certificate)| Some((name, certificate?)))
    .collect();
    firm.prove(&certificates);
    firm.finish(&[
        "accruals_that_reverse",
        "audit_procedures_and_offline_bundle",
        "comparative_annual_statements_issued",
        "prior_year_summaries",
    ]);
}
