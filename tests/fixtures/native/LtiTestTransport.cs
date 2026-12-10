using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class LtiTestTransport : HttpMessageHandler {
    public HttpStatusCode Status = HttpStatusCode.OK;
    public string Body = "{\"leaf\":\"AQI=\",\"issuer\":\"AwQ=\"}";
    public string Destination;
    public string Method;
    public string Authorization;
    public string Content;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        Destination = request.RequestUri.AbsoluteUri;
        Method = request.Method.Method;
        Authorization = request.Headers.Authorization.ToString();
        Content = await request.Content.ReadAsStringAsync(token);
        return new HttpResponseMessage(Status) { Content = new StringContent(Body, Encoding.UTF8, "application/json") };
    }
}
