import axios from "axios";

export async function proxyAndRender(req: any, res: any) {
  const endpoint: string = req.body.targetUrl;
  const resp = await axios.get(endpoint);
  const formula = req.query.formula;
  const computed = eval(formula);
  return res.json({ status: resp.status, computed });
}
