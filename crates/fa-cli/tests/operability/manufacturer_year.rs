//! A small manufacturer keeps its books for a year with `fa` alone
//! (fa-r8zg.50).
//!
//! Two legal entities in one book: MILL makes and sells stools, WEST is its
//! sales office. Machines, stock by lot, a loan and sales inside the group
//! meet foreign receipts, equal salaries and a prepaid policy. The rules are
//! those of the consulting firm's year: papers never change to fit.

// Cents are written behind the thousands: `6_495_00` is 6,495.00.
#![allow(clippy::inconsistent_digit_grouping)]

use std::collections::BTreeMap;

use fa_cli::json::Json;

use super::firm::{Firm, day, field, last_day, leg, list, period, usd, word};

/// The accounts this firm adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 16] = [
    r#"{"code":"1205","name":"Accounts receivable, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Euro receivable valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1310","name":"Finished goods, by lot","type":"Asset","unit":"any","parent":"1","roles":["inventory"]}"#,
    r#"{"code":"1319","name":"Finished goods, pieces","type":"Equity","unit":"PCS"}"#,
    r#"{"code":"1410","name":"Prepaid expenses used","type":"Asset","unit":"USD","parent":"1","normal_balance":"credit","roles":["other_current_asset"]}"#,
    r#"{"code":"1610","name":"Investment in Weaver West","type":"Asset","unit":"USD","parent":"1","roles":["investment_in_subsidiary"]}"#,
    r#"{"code":"1700","name":"Due from group","type":"Asset","unit":"USD","parent":"1","roles":["intercompany"]}"#,
    r#"{"code":"2800","name":"Due to group","type":"Liability","unit":"USD","parent":"2","roles":["intercompany"]}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4010","name":"Sales revenue, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4800","name":"Sales to group","type":"Revenue","unit":"USD","parent":"4","roles":["intercompany_activity"]}"#,
    r#"{"code":"4910","name":"Gain or loss on equipment sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"5800","name":"Cost of goods bought from group","type":"Expense","unit":"USD","parent":"5","roles":["intercompany_activity"]}"#,
    r#"{"code":"9010","name":"Machine hours run","type":"Statistical","unit":"HOUR"}"#,
];

const PARTIES: [(&str, &str, &str); 9] = [
    ("OAKLEY", "Customer", "Oakley Kitchens"),
    ("PINES", "Customer", "Pines Hotel"),
    ("KOELN", "Customer", "Koelner Moebel"),
    ("TIMBER", "Vendor", "Northern Timber"),
    ("MACHINES", "Vendor", "Alder Machine Tools"),
    ("INSURER", "Vendor", "Harbor Mutual"),
    ("BANK", "Bank", "First River Bank"),
    ("EMP-LANE", "Employee", "Robin Lane"),
    ("EMP-DIAZ", "Employee", "Sam Diaz"),
];

type Papers = BTreeMap<(String, String), i64>;

/// What later months need from earlier ones.
#[derive(Default)]
struct Year {
    oakley: String,
    koeln: String,
    misfiled_fee: String,
}

struct Manufacturer(Firm);

/// The line of a sale from stock.
fn stools(pieces: u32, price: &str) -> String {
    format!(
        "qty={pieces} unit_price=\"{price}\" inventory=1310 quantity_unit=PCS \
         quantity_offset=1319 cost_offset=5000 lot_law=FIFO item=stool"
    )
}

/// A leg in anything but dollars, or one that names a person or a bank.
fn other_leg(side: &str, account: &str, amount: &str, party: Option<&str>) -> String {
    let party = party.map_or(String::new(), |party| format!(r#","party":"{party}""#));
    format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}"{party}}}"#)
}

impl Manufacturer {
    fn set_up(&mut self) {
        let firm = &mut self.0;
        firm.fa(
            "book create --name 'Weaver Millworks' --base-unit USD --calendar monthly \
             --time-zone UTC --entity 'MILL:Weaver Millworks' --entity 'WEST:Weaver West' \
             --opening-date 2024-01-01",
        );
        firm.fa("chart import --template us-gaap-smb");
        firm.fa("unit add PCS --scale 0 --kind commodity");
        firm.open_accounts(&OWN_ACCOUNTS);
        firm.add_years_and_people(&PARTIES);
        firm.fa(
            "party relate MILL WEST --kind owns --basis equity_voting --valid-from 2025-01-01 \
             --pct 1/1",
        );
        firm.fa(
            "chart lot-policy set --account 1310 --law FIFO --regime US-GAAP --date 2025-01-01 \
             --key finished-goods",
        );
        firm.route_the_close(&["4700", "4710", "4800", "4910", "5800"], "4010");
        firm.entity = "MILL";
    }

    fn month(&mut self, m: usize, year: &mut Year) {
        let before = self.0.papers.clone();
        let code = period(m);
        self.0.month.clone_from(&code);
        self.0.open_month(&code);
        if (2..=4).contains(&m) {
            // Last month's interest was taken back on the first, and the bank
            // draws it on the fifth.
            let firm = &mut self.0;
            firm.moves(&[("7000", -300_00), ("2200", 300_00)]);
            firm.enter(
                &format!("loan-interest-{m:02}"),
                &day(m, 5),
                "BankStatement",
                &[("7000", 300_00), ("1010", -300_00)],
            );
        }
        match m {
            1 => self.january(year),
            2 => self.february(year),
            3 => self.march(year),
            4 => {
                self.0.agent_drafts_a_bill("TIMBER", "SUP-1", &day(4, 10));
                self.repay_the_loan();
            }
            // The fee was for a box of cheque forms.
            8 => self.0.restate_february(
                &year.misfiled_fee,
                (
                    "WrongAccount",
                    "The bank explains its charge of 26 February: 35.00 for cheque forms\n",
                ),
                &[("6400", 35_00), ("6800", -35_00)],
            ),
            _ => {}
        }
        self.every_month(m);
        self.0.ties(&last_day(m));
        if m <= 3 {
            self.consolidate(m, &before);
        }
        self.0.close_period(&code);
    }

    /// Contract work, wages for two people on one salary, machine hours, and
    /// the charges of the month's end.
    fn every_month(&mut self, m: usize) {
        let firm = &mut self.0;
        firm.enter(
            &format!("contract-work-{m:02}"),
            &day(m, 15),
            "BankStatement",
            &[("1010", 11_000_00), ("4100", -11_000_00)],
        );
        firm.post(
            &format!("payroll-{m:02}"),
            &day(m, 28),
            &[
                other_leg("debit", "6100", "4000.00 USD", Some("EMP-LANE")),
                other_leg("debit", "6100", "4000.00 USD", Some("EMP-DIAZ")),
                leg("debit", "6150", 612_00),
                leg("credit", "1010", 8_612_00),
            ],
            "Spreadsheet",
            "",
        );
        firm.moves(&[("6100", 8_000_00), ("6150", 612_00), ("1010", -8_612_00)]);
        firm.met.insert("payroll_equal_salaries");
        firm.post(
            &format!("machine-hours-{m:02}"),
            &day(m, 28),
            &[other_leg("debit", "9010", "120.00 HOUR", None)],
            "Spreadsheet",
            "",
        );
        firm.shows_hours(m, 120);

        let code = period(m);
        let memo = firm.doc(
            &format!("month-end-{m:02}.txt"),
            "Workpaper",
            &format!("Month-end charges for {code}\n"),
        );
        let mut charges = vec![
            ("depreciate", "SAW", ("6700", "1590"), 800_00),
            ("amortize", "POLICY", ("6300", "1410"), 250_00),
        ];
        if m <= 2 {
            charges.push(("depreciate", "LATHE", ("6700", "1590"), 500_00));
        }
        for (verb, schedule, (expense, used), cents) in charges {
            firm.fa(&format!(
                "{verb} --schedule {schedule} --period {code} --key {schedule}-{m:02} \
                 --evidence D:{memo}"
            ));
            firm.moves(&[(expense, cents), (used, -cents)]);
        }
        if m <= 3 {
            firm.accrue(
                m,
                "7000",
                300_00,
                "6 percent on 60,000.00 for one month: 300.00",
            );
        }
    }

    // ---- January

    fn january(&mut self, year: &mut Year) {
        let firm = &mut self.0;
        firm.enter(
            "capital",
            &day(1, 2),
            "BankStatement",
            &[("1010", 200_000_00), ("3000", -200_000_00)],
        );
        firm.enter_between(
            "west-funding",
            &day(1, 3),
            &[
                ("MILL", &[("1610", 20_000_00), ("1010", -20_000_00)]),
                ("WEST", &[("1010", 20_000_00), ("3000", -20_000_00)]),
            ],
            "",
        );
        firm.post(
            "loan-draw",
            &day(1, 4),
            &[
                leg("debit", "1010", 60_000_00),
                other_leg("credit", "2700", "60000.00 USD", Some("BANK")),
            ],
            "Contract",
            "",
        );
        firm.moves(&[("1010", 60_000_00), ("2700", -60_000_00)]);
        self.buy_the_machines_and_the_policy();
        self.make_stools("lot-1", &day(1, 10), 100, 5_000_00);
        self.make_stools("lot-2", &day(1, 20), 100, 5_600_00);

        // 60 stools at 90.00, from the first lot at 50.00 each.
        let firm = &mut self.0;
        year.oakley = firm.invoice(
            "OAKLEY",
            "M-001",
            &day(1, 22),
            &stools(60, "90.00 USD"),
            "--receivable 1200 --revenue 4000",
        );
        firm.moves(&[("1200", 5_400_00), ("4000", -5_400_00)]);
        firm.moves(&[("5000", 3_000_00), ("1310", -3_000_00)]);
        self.send_stools_to_the_sales_office();
    }

    fn buy_the_machines_and_the_policy(&mut self) {
        let firm = &mut self.0;
        for (vendor, number, line, schedule, account, cost) in [
            (
                "MACHINES",
                "AM-100",
                r#"amount="48000.00 USD" account=1510 item=saw"#,
                "SAW --kind depreciation --periods 60 --expense 6700 --accumulated 1590",
                "1510",
                48_000_00,
            ),
            (
                "MACHINES",
                "AM-101",
                r#"amount="24000.00 USD" account=1510 item=lathe"#,
                "LATHE --kind depreciation --periods 48 --expense 6700 --accumulated 1590",
                "1510",
                24_000_00,
            ),
            (
                "INSURER",
                "POL-9",
                r#"amount="3000.00 USD" account=1400 item=policy"#,
                "POLICY --kind amortization --periods 12 --expense 6300 --accumulated 1410",
                "1400",
                3_000_00,
            ),
        ] {
            let bill = firm.bill(vendor, number, &day(1, 5), line);
            firm.pay(vendor, &format!("W-{number}"), &day(1, 9), &bill, cost);
            // Leg 0 of a bill is the payable, leg 1 what was bought.
            firm.fa(&format!(
                "schedule asset create {schedule} --acquisition {bill} --leg 1 \
                 --first-period FY2025-P01 --salvage '0.00 USD' --rounding-law HalfEven \
                 --date 2025-01-05 --key {number}"
            ));
            firm.moves(&[(account, cost), ("1010", -cost)]);
        }
    }

    /// Goods from the workshop: pieces and what they cost enter one lot.
    fn make_stools(&mut self, lot: &str, date: &str, pieces: u32, cost: i64) {
        let pieces = format!("{pieces} PCS");
        self.0.post(
            lot,
            date,
            &[
                other_leg("debit", "1310", &pieces, None),
                other_leg("credit", "1319", &pieces, None),
                leg("debit", "1310", cost),
                leg("credit", "1010", cost),
            ],
            "Spreadsheet",
            "",
        );
        self.0.moves(&[("1310", cost), ("1010", -cost)]);
    }

    /// 40 stools go to WEST at 70.00. They leave MILL's first lot at 50.00
    /// each, and WEST sells all of them that week at 100.00 for cash.
    fn send_stools_to_the_sales_office(&mut self) {
        let firm = &mut self.0;
        let note = firm.doc(
            "delivery-note-1.txt",
            "Memo",
            "40 stools to Weaver West at 70.00\n",
        );
        firm.fa(&format!(
            "dispose --account 1310 --quantity '40 PCS' --quantity-offset 1319 \
             --cost-offset 5000 --date 2025-01-24 --key delivery-1 --evidence {note} \
             --dimension legal_entity:MILL"
        ));
        firm.moves(&[("5000", 2_000_00), ("1310", -2_000_00)]);
        firm.enter_between(
            "group-sale-1",
            &day(1, 24),
            &[
                ("MILL", &[("1700", 2_800_00), ("4800", -2_800_00)]),
                ("WEST", &[("5800", 2_800_00), ("2800", -2_800_00)]),
            ],
            r#","description":"Stools to the sales office","intercompany_pairs":[{"pair_key":"group-sale-1-balance","left_leg":0,"right_leg":3},{"pair_key":"group-sale-1-income","left_leg":1,"right_leg":2}]"#,
        );
        firm.entity = "WEST";
        firm.enter(
            "west-sales",
            &day(1, 30),
            "BankStatement",
            &[("1010", 4_000_00), ("4000", -4_000_00)],
        );
        firm.entity = "MILL";
        firm.met.insert("intercompany");
    }

    // ---- February

    fn february(&mut self, year: &mut Year) {
        let firm = &mut self.0;
        // Oakley returns five stools and pays for the rest. The five go back
        // into stock at what they cost.
        let oakley = &year.oakley;
        firm.invoice(
            "OAKLEY",
            "CN-1",
            &day(2, 5),
            r#"amount="450.00 USD" account=4500 item=returned"#,
            &format!("--receivable 1200 --credit-against {oakley}"),
        );
        firm.moves(&[("4500", 450_00), ("1200", -450_00)]);
        firm.post(
            "returned-goods",
            &day(2, 5),
            &[
                other_leg("debit", "1310", "5 PCS", None),
                other_leg("credit", "1319", "5 PCS", None),
                leg("debit", "1310", 250_00),
                leg("credit", "5000", 250_00),
            ],
            "Spreadsheet",
            "",
        );
        firm.moves(&[("1310", 250_00), ("5000", -250_00)]);
        firm.collect(
            "OAKLEY",
            "ACH-1",
            &day(2, 18),
            4_950_00,
            &format!("--receivable 1200 --applies {oakley}:0"),
        );
        firm.moves(&[("1010", 4_950_00), ("1200", -4_950_00)]);

        // 20 stools to Koeln at 100.00 euro and 1.05. The second lot is older
        // than the returned five, so they cost 56.00 each.
        let rate = firm.rate("spot_close", &day(2, 14), 105);
        year.koeln = firm.invoice(
            "KOELN",
            "KO-1",
            &day(2, 14),
            &stools(20, "100.00 EUR"),
            &format!("--receivable 1205 --revenue 4010 --fx-rate {rate}"),
        );
        firm.moves(&[("1205", 2_100_00), ("4010", -2_100_00)]);
        firm.moves(&[("5000", 1_120_00), ("1310", -1_120_00)]);
        // At 1.08 the 2,000.00 euro are worth 60.00 more.
        firm.revalue(2, 108, 60_00);

        firm.enter_between(
            "group-payment",
            &day(2, 20),
            &[
                ("WEST", &[("2800", 2_800_00), ("1010", -2_800_00)]),
                ("MILL", &[("1010", 2_800_00), ("1700", -2_800_00)]),
            ],
            "",
        );
        year.misfiled_fee = firm.enter(
            "bank-fee-02",
            &day(2, 26),
            "BankStatement",
            &[("6800", 35_00), ("1010", -35_00)],
        );
        let copy = firm.doc("invoice-copy.txt", "Invoice", "Invoice M-001, paper copy\n");
        let again = format!(
            "invoice --party OAKLEY --number M-001 --date 2025-01-22 --receivable 1200 \
             --line 'amount=\"5400.00 USD\" account=4000 item=stools' --evidence {copy} \
             --entity MILL --as partner"
        );
        firm.entered_again(&again, "M-001");
    }

    // ---- March and April

    fn march(&mut self, year: &Year) {
        let firm = &mut self.0;
        // 85 stools at 95.00: the last 80 of the second lot at 56.00 and the
        // returned five at 50.00.
        firm.invoice(
            "PINES",
            "M-002",
            &day(3, 12),
            &stools(85, "95.00 USD"),
            "--receivable 1200 --revenue 4000",
        );
        firm.moves(&[("1200", 8_075_00), ("4000", -8_075_00)]);
        firm.moves(&[("5000", 4_730_00), ("1310", -4_730_00)]);
        firm.met.insert("inventory_lots");

        // Bought for 24,000.00; two charges of 500.00 leave 23,000.00; sold
        // for 21,500.00 at a loss of 1,500.00.
        let receipt = firm.doc(
            "lathe-sold.txt",
            "Receipt",
            "Lathe sold on 10 March 2025 for 21,500.00\n",
        );
        firm.fa(&format!(
            "asset dispose --schedule LATHE --date 2025-03-10 --final-period none \
             --proceeds '21500.00 USD' --proceeds-account 1010 --gain-loss 4910 \
             --key sell-lathe --evidence D:{receipt}"
        ));
        firm.moves(&[
            ("1510", -24_000_00),
            ("1590", 1_000_00),
            ("1010", 21_500_00),
            ("4910", 1_500_00),
        ]);

        // Koeln pays 2,000.00 euro, credited at 1.10: 100.00 more than was
        // booked is realized, and the valuation of 60.00 is released.
        let koeln = &year.koeln;
        let rate = firm.rate("settlement", &day(3, 18), 110);
        firm.collect(
            "KOELN",
            "SEPA-1",
            &day(3, 18),
            2_200_00,
            &format!(
                "--receivable 1205 --applies '{koeln}:0=2000.00 EUR' --fx-rate {rate} \
                 --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710"
            ),
        );
        firm.moves(&[("1010", 2_200_00), ("1205", -2_100_00), ("4710", -100_00)]);
        firm.moves(&[("1206", -60_00), ("4700", 60_00)]);
        firm.met.insert("foreign_receipts_and_revaluation");
    }

    fn repay_the_loan(&mut self) {
        let firm = &mut self.0;
        firm.post(
            "loan-repaid",
            &day(4, 6),
            &[
                other_leg("debit", "2700", "60000.00 USD", Some("BANK")),
                leg("credit", "1010", 60_000_00),
            ],
            "BankStatement",
            "",
        );
        firm.moves(&[("2700", 60_000_00), ("1010", -60_000_00)]);
        firm.met.insert("loan_with_interest");
    }

    // ---- the group

    /// The group's month: both entities together, less what they own, owe and
    /// sold of each other.
    fn consolidate(&mut self, m: usize, before: &Papers) {
        let group = |papers: &Papers, first: &[char]| -> i64 {
            let inside = ["1610", "1700", "2800", "4800", "5800"];
            papers
                .iter()
                .filter(|((_, account), _)| {
                    account.starts_with(first) && !inside.contains(&account.as_str())
                })
                .map(|(_, cents)| cents)
                .sum()
        };
        let now = &self.0.papers;
        let revenue = group(before, &['4']) - group(now, &['4']);
        let expense = group(now, &['5', '6', '7']) - group(before, &['5', '6', '7']);
        let assets = group(now, &['1']);
        let liabilities = -group(now, &['2']);
        self.group_shows(
            &format!("consolidate --period {} --functional", period(m)),
            [revenue, expense, assets, liabilities],
        );
    }

    /// The lines of a consolidation, and what follows from them.
    fn group_shows(
        &mut self,
        command: &str,
        [revenue, expense, assets, liabilities]: [i64; 4],
    ) -> Option<Vec<Json>> {
        let printed = self.0.attempt(command)?;
        for (statement, code, papers) in [
            ("income_statement", "revenue", revenue),
            ("income_statement", "expense", expense),
            ("income_statement", "net_income", revenue - expense),
            ("balance_sheet", "assets", assets),
            ("balance_sheet", "liabilities", liabilities),
            ("balance_sheet", "total_equity", assets - liabilities),
            ("balance_sheet", "balance_check", 0),
        ] {
            let shown = list(field(&printed[0], statement), "lines")
                .iter()
                .find(|row| word(row, "code") == code)
                .map(|row| field(row, "amounts").clone());
            let expected = Json::Arr(vec![Json::Str(usd(papers))]);
            self.0.expect(
                shown.as_ref() == Some(&expected),
                format!("{command}, {code}: papers {}, group {shown:?}", usd(papers)),
            );
        }
        Some(printed)
    }

    // ---- after December

    fn close_the_year(&mut self) {
        let firm = &mut self.0;
        firm.month = "year-end".to_string();
        // Every stool is sold, and the ledger agrees with the machines.
        let stock = firm.fa("open-items --account 1310");
        let left: Vec<String> = list(&stock, "items")
            .iter()
            .map(|lot| word(lot, "open"))
            .filter(|open| !open.starts_with("0 ") && !open.starts_with("0.00 "))
            .collect();
        // Three lots in and four sales out, each with pieces and a cost.
        firm.expect(
            left.is_empty() && list(&stock, "items").len() == 14,
            format!("lots left: {left:?} in {}", stock.render()),
        );
        let assets = firm.fa("verify assets");
        firm.expect(
            field(&assets, "tied") == &Json::Bool(true),
            format!("the asset register differs: {}", assets.render()),
        );
        // Worked out by hand from the papers. Income: contract work
        // 132,000.00, stools 13,475.00 less 450.00 returned, 2,100.00 of euro
        // sales, 100.00 of exchange gain, 2,800.00 sold to WEST and 4,000.00
        // sold by WEST, less 1,500.00 lost on the lathe: 152,525.00. Costs:
        // stools 10,600.00, WEST's purchases 2,800.00, salaries 96,000.00,
        // employer tax 7,344.00, interest 900.00, machines 10,600.00, policy
        // 3,000.00, supplies 240.00 and cheque forms 35.00: 131,519.00.
        assert_eq!(firm.income(), 21_006_00);
        assert_eq!(firm.balance("1010"), 243_891_00);
        assert_eq!(firm.balance("1310"), 0, "every stool is sold");
        assert_eq!(firm.balance("1700") + firm.balance("2800"), 0);
        assert_eq!(firm.balance("1700"), 0, "the group owes itself nothing");
        assert_eq!(firm.balance("1510") + firm.balance("1590"), 38_400_00);
        // The audit costs 900.00.
        assert_eq!(firm.close_the_year(900_00, "4010"), 20_106_00);
        firm.attempt("verify registers --fiscal-year 2025");

        // December alone: 11,000.00 earned, 8,612.00 of wages and 1,050.00 of
        // charges. The group then holds 243,891.00 in cash, 8,075.00 due from
        // Pines and the saw at 38,400.00, and owes 240.00 and 900.00.
        let printed = self.group_shows(
            "consolidate --period FY2025-P12 --functional --certify",
            [11_000_00, 9_662_00, 290_366_00, 1_140_00],
        );
        if let Some(certificate) = printed.as_ref().and_then(|lines| lines.last()) {
            let certificate = word(certificate, "oid");
            self.0.attempt(&format!("replay C:{certificate}"));
        }
    }
}

pub(super) fn keep_the_books() {
    let mut mill = Manufacturer(Firm::new("manufacturer"));
    mill.set_up();
    let firm = &mut mill.0;
    firm.migrate_opening_balances(&[
        ("1010", "Operating checking", 30_000_00),
        ("3000", "Common stock", -30_000_00),
    ]);
    firm.load_the_year_before(|month| {
        let sales = 12_000_00 + 40_00 * month;
        vec![
            ("1010", sales - 9_000_00),
            ("5000", 7_000_00),
            ("6000", 2_000_00),
            ("4000", -sales),
        ]
    });
    // 12 x 3,000.00 + 40.00 x (1 + ... + 12).
    assert_eq!(firm.balance("3200"), -39_120_00);
    let mut year = Year::default();
    for month in 1..=12 {
        mill.month(month, &mut year);
    }
    mill.close_the_year();
    let mut firm = mill.0;
    let income =
        firm.issue_to_the_lender("income-statement", &[("net_income", 20_106_00, 39_120_00)]);
    let balance_sheet = firm.issue_to_the_lender(
        "balance-sheet",
        &[
            ("equity", 309_226_00, 69_120_00),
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
        "prepaid_expense_schedule",
        "prior_year_summaries",
    ]);
}
