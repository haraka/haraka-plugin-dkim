import * as dkim from 'haraka-plugin-dkim'
import {
  DKIMObject,
  DKIMSignStream,
  DKIMVerifyStream,
  type DKIMResult,
  type SignatureResult,
  type VerifyOutcome,
} from 'haraka-plugin-dkim/lib/dkim'

const signer = new DKIMSignStream(
  {
    selector: 's',
    domain: 'example.com',
    private_key: 'pem',
    headers: ['from'],
  },
  { get_all: (name: string) => [name] },
)
const dkim_header: Promise<string> = signer.done

const verifier = new DKIMVerifyStream({ timeout: 5, allowed_time_skew: 60 })
const outcome: Promise<VerifyOutcome> = verifier.done
const first: Promise<SignatureResult | undefined> = verifier.done.then(
  (o) => o.results[0],
)

const obj = new DKIMObject('DKIM-Signature: v=1', {})
const verdict: Promise<DKIMResult> = obj.done
const canon: Buffer = DKIMObject.canonicalize(Buffer.from('a  b\r\n'))

const headers: string[] = dkim.get_headers_to_sign.call({})

const hooks: Array<(...args: any[]) => unknown> = [
  dkim.register,
  dkim.note_relaying,
  dkim.hook_pre_send_trans_email,
  dkim.dkim_verify,
]

// @ts-expect-error the verify stream no longer takes a callback
new DKIMVerifyStream({}, () => {})

// @ts-expect-error the sign stream needs the message header
new DKIMSignStream({
  selector: 's',
  domain: 'example.com',
  private_key: 'pem',
  headers: [],
})

export { dkim_header, outcome, first, verdict, canon, headers, hooks }
