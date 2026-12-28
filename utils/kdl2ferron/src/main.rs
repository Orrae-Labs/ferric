#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Arg, ArgAction, ArgMatches, Command, crate_name, crate_version};

use ferron_kdl2ferron::convert_file;

fn parse_arguments() -> ArgMatches {
    Command::new(crate_name!())
    .version(crate_version!())
    .about("A utility that attempts to convert Ferron 2 KDL configuration to Ferron 3 \"ferron.conf\" configuration")
    .arg(
      Arg::new("input")
        .help("The name of an input file, containing Ferron 2 KDL configuration")
        .required(true)
        .action(ArgAction::Set)
        .value_parser(PathBuf::from_str),
    )
    .arg(
      Arg::new("output")
        .help("The name of an output file, containing Ferron 3 \"ferron.conf\" configuration")
        .required(true)
        .action(ArgAction::Set)
        .value_parser(PathBuf::from_str),
    )
    .get_matches()
}

fn main() -> ExitCode {
    let args = parse_arguments();

    let Some(input_pathbuf) = args.get_one::<PathBuf>("input") else {
        eprintln!("Cannot obtain the input file path");
        return ExitCode::FAILURE;
    };
    let Some(output_pathbuf) = args.get_one::<PathBuf>("output") else {
        eprintln!("Cannot obtain the output file path");
        return ExitCode::FAILURE;
    };

    let conversion = match convert_file(input_pathbuf) {
        Ok(conversion) => conversion,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = fs::write(output_pathbuf, conversion.config) {
        eprintln!("Error writing the server configuration: {err}");
        return ExitCode::FAILURE;
    }

    for warning in conversion.warnings {
        eprintln!("Warning: {warning}");
    }

    ExitCode::SUCCESS
}
