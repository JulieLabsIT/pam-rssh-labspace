use std::error::Error;
use std::fmt::Formatter;
use std::fmt::{Display, Result};

#[derive(Debug)]
pub enum RsshErr {
    ParsePubkeyErr,
    AgentFailureErr,
    SignVerifyErr,
    InvalidSigErr,
    InvalidRspErr,
    GetUserErr,
    UsernameDecodeErr,
    GetUidErr,
    InvalidLogLvlErr,
    OptNameErr(String),
    OptValEmptyErr(String),
    OptVarErr(String),
    SendPromptErr,
    CmdlineTooLongErr(usize),
    ChallengeErr(String),
}

impl RsshErr {
    pub fn into_ptr(self) -> Box<Self> {
        Box::new(self)
    }
}

macro_rules! S {
    ($s:expr) => {
        String::from($s)
    };
}

impl Display for RsshErr {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let msg = match self {
            RsshErr::ParsePubkeyErr => S!("Failed to parse the public key"),
            RsshErr::AgentFailureErr => S!("SSH-Agent reports failure"),
            RsshErr::SignVerifyErr => S!("Signature verification failed"),
            RsshErr::InvalidSigErr => S!("Invalid signature format"),
            RsshErr::InvalidRspErr => S!("Invalid type of response"),
            RsshErr::GetUserErr => S!("Failed to get user name"),
            RsshErr::UsernameDecodeErr => S!("Failed to decode the user name"),
            RsshErr::GetUidErr => S!("Cannot get uid of specified user"),
            RsshErr::InvalidLogLvlErr => S!("Invalid log level"),
            RsshErr::OptNameErr(name) => format!("Unknown option name `{}`", name),
            RsshErr::OptValEmptyErr(name) => format!("Value of option `{}` is empty", name),
            RsshErr::OptVarErr(name) => format!("Failed to evaluate variables in option `{}`", name),
            RsshErr::SendPromptErr => S!("Failed to send prompt message"),
            RsshErr::CmdlineTooLongErr(len) => format!("Command line is too long to send to the agent ({} bytes)", len),
            RsshErr::ChallengeErr(name) => format!("Unknown challenge `{}`", name),
        };
        f.write_str(&msg)
    }
}

impl Error for RsshErr {}
