'use strict';

// Agent catalog: one row per app with no runtime dependencies.
// The homes field lists are dirs under a profile root (`os` filters the
// platform), configs are files + format, bins are PATH evidence, write names the file format only.
// provenance 'provisional' means an inferred home (never actionable alone). icon is never fetched at runtime.

const iconClaude = "<svg fill=\"#D97757\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z\"/></svg>";
const iconOpenAI = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z\"/></svg>";
const iconGemini = "<svg fill=\"#8E75B2\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81\"/></svg>";
const iconOpencode = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M22 24H2V0h20zM17 4.8H7v14.4h10z\"/></svg>";
const iconCursor = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M11.503.131 1.891 5.678a.84.84 0 0 0-.42.726v11.188c0 .3.162.575.42.724l9.609 5.55a1 1 0 0 0 .998 0l9.61-5.55a.84.84 0 0 0 .42-.724V6.404a.84.84 0 0 0-.42-.726L12.497.131a1.01 1.01 0 0 0-.996 0M2.657 6.338h18.55c.263 0 .43.287.297.515L12.23 22.918c-.062.107-.229.064-.229-.06V12.335a.59.59 0 0 0-.295-.51l-9.11-5.257c-.109-.063-.064-.23.061-.23\"/></svg>";
const iconWindsurf = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M23.55 5.067c-1.2038-.002-2.1806.973-2.1806 2.1765v4.8676c0 .972-.8035 1.7594-1.7597 1.7594-.568 0-1.1352-.286-1.4718-.7659l-4.9713-7.1003c-.4125-.5896-1.0837-.941-1.8103-.941-1.1334 0-2.1533.9635-2.1533 2.153v4.8957c0 .972-.7969 1.7594-1.7596 1.7594-.57 0-1.1363-.286-1.4728-.7658L.4076 5.1598C.2822 4.9798 0 5.0688 0 5.2882v4.2452c0 .2147.0656.4228.1884.599l5.4748 7.8183c.3234.462.8006.8052 1.3509.9298 1.3771.313 2.6446-.747 2.6446-2.0977v-4.893c0-.972.7875-1.7593 1.7596-1.7593h.003a1.798 1.798 0 0 1 1.4718.7658l4.9723 7.0994c.4135.5905 1.05.941 1.8093.941 1.1587 0 2.1515-.9645 2.1515-2.153v-4.8948c0-.972.7875-1.7594 1.7596-1.7594h.194a.22.22 0 0 0 .2204-.2202v-4.622a.22.22 0 0 0-.2203-.2203Z\"/></svg>";
const iconCodeium = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M1 0a1 1 0 0 0-1 1v22c0 .063.007.124.018.184L0 23.199l.025.026c.103.443.5.775.975.775h22a1 1 0 0 0 1-1V1a1 1 0 0 0-1-1H1zm.707 1h20.582l-2 2H3.707l-2-2zM23 1.705v20.588l-2-2V3.705l2-2zM1 1.707l2 2v16.492l-2 2V1.707zM4 4h16v16H4V4zm3.537 3c-1.006 0-1.51.535-1.51 1.605v2.297c0 .4-.184.6-.554.6a.47.47 0 0 0-.344.139.512.512 0 0 0-.129.365.49.49 0 0 0 .129.353.47.47 0 0 0 .344.139c.37 0 .554.2.554.6v2.297c0 1.07.504 1.605 1.51 1.605.136 0 .248-.05.334-.148A.494.494 0 0 0 8 16.498a.512.512 0 0 0-.129-.365.439.439 0 0 0-.334-.139c-.376 0-.564-.199-.564-.6v-2.296c0-.46-.1-.823-.297-1.092.099-.138.173-.3.222-.485.05-.183.075-.389.075-.619V8.605c0-.4.188-.6.564-.6a.439.439 0 0 0 .334-.138A.499.499 0 0 0 8 7.512a.53.53 0 0 0-.129-.364A.425.425 0 0 0 7.537 7zm8.926 0a.425.425 0 0 0-.334.148.53.53 0 0 0-.129.364.5.5 0 0 0 .129.355.439.439 0 0 0 .334.139c.376 0 .564.199.564.6v2.296c0 .23.025.436.075.62.049.183.123.346.222.484-.197.27-.297.632-.297 1.092v2.297c0 .4-.188.6-.564.6a.439.439 0 0 0-.334.138.512.512 0 0 0-.129.365c0 .145.043.262.129.354a.425.425 0 0 0 .334.148c1.006 0 1.51-.535 1.51-1.605v-2.297c0-.4.184-.6.554-.6a.439.439 0 0 0 .334-.139.475.475 0 0 0 .139-.353.492.492 0 0 0-.139-.365.439.439 0 0 0-.334-.139c-.37 0-.554-.2-.554-.6V8.605c0-1.07-.504-1.605-1.51-1.605zm-7.25 6a.737.737 0 0 0-.496.227.717.717 0 0 0-.217.529.74.74 0 0 0 .75.744.74.74 0 0 0 .75-.744.717.717 0 0 0-.217-.53A.71.71 0 0 0 9.25 13h-.037zm2.75 0a.737.737 0 0 0-.496.227.717.717 0 0 0-.217.529.74.74 0 0 0 .217.53c.152.143.33.214.533.214a.74.74 0 0 0 .75-.744.717.717 0 0 0-.217-.53A.71.71 0 0 0 12 13h-.037zm2.75 0a.737.737 0 0 0-.496.227.717.717 0 0 0-.217.529.74.74 0 0 0 .217.53c.152.143.33.214.533.214a.74.74 0 0 0 .75-.744.717.717 0 0 0-.217-.53.71.71 0 0 0-.533-.226h-.037zm-11.1 8h16.68l2 2H1.613l2-2z\"/></svg>";
const iconTrae = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M24 20.5H3.5V17H0V3.5h24ZM3.5 17h17V7h-17Zm8.5-5-2.5 2.5L7 12l2.5-2.5Zm7 0-2.5 2.5L14 12l2.5-2.5z\"/></svg>";
const iconCline = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"m23.365 13.556-1.442-2.895V8.994c0-2.764-2.218-5.002-4.954-5.002h-2.464c.178-.367.276-.779.276-1.213A2.77 2.77 0 0 0 12.018 0a2.77 2.77 0 0 0-2.763 2.779c0 .434.098.846.276 1.213H7.067c-2.736 0-4.954 2.238-4.954 5.002v1.667L.64 13.549c-.149.29-.149.636 0 .927l1.472 2.855v1.667C2.113 21.762 4.33 24 7.067 24h9.902c2.736 0 4.954-2.238 4.954-5.002V17.33l1.44-2.865c.143-.286.143-.622.002-.91m-12.854 2.36a2.27 2.27 0 0 1-2.261 2.273 2.27 2.27 0 0 1-2.261-2.273v-4.042A2.27 2.27 0 0 1 8.249 9.6a2.267 2.267 0 0 1 2.262 2.274zm7.285 0a2.27 2.27 0 0 1-2.26 2.273 2.27 2.27 0 0 1-2.262-2.273v-4.042A2.267 2.267 0 0 1 15.535 9.6a2.267 2.267 0 0 1 2.261 2.274z\"/></svg>";
const iconQwen = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M23.919 14.545 20.817 9.17l1.47-2.544a.56.56 0 0 0 0-.566l-1.633-2.83a.57.57 0 0 0-.49-.283h-6.207L12.487.402a.57.57 0 0 0-.49-.284H8.732a.56.56 0 0 0-.49.284L5.139 5.775h-2.94a.56.56 0 0 0-.49.284L.077 8.887a.56.56 0 0 0 0 .567L3.18 14.83l-1.47 2.545a.56.56 0 0 0 0 .566l1.634 2.83a.57.57 0 0 0 .49.283h6.205l1.47 2.545a.57.57 0 0 0 .49.284h3.266a.57.57 0 0 0 .49-.284l3.104-5.375h2.94a.57.57 0 0 0 .49-.283l1.634-2.828a.55.55 0 0 0-.004-.568M8.733.686l1.634 2.828-1.634 2.828H21.8L20.164 9.17H7.425L5.63 6.06Zm1.306 19.801-6.205-.002 1.634-2.83h3.265L2.201 6.344h3.267q3.182 5.517 6.367 11.032zm10.124-5.66L18.53 12l-6.532 11.315-1.634-2.83c2.129-3.673 4.25-7.351 6.373-11.028h3.592l3.102 5.374z\"/></svg>";
const iconZed = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M2.25 1.5a.75.75 0 0 0-.75.75v16.5H0V2.25A2.25 2.25 0 0 1 2.25 0h20.095c1.002 0 1.504 1.212.795 1.92L10.764 14.298h3.486V12.75h1.5v1.922a1.125 1.125 0 0 1-1.125 1.125H9.264l-2.578 2.578h11.689V9h1.5v9.375a1.5 1.5 0 0 1-1.5 1.5H5.185L2.562 22.5H21.75a.75.75 0 0 0 .75-.75V5.25H24v16.5A2.25 2.25 0 0 1 21.75 24H1.655C.653 24 .151 22.788.86 22.08L13.19 9.75H9.75v1.5h-1.5V9.375A1.125 1.125 0 0 1 9.375 8.25h5.314l2.625-2.625H5.625V15h-1.5V5.625a1.5 1.5 0 0 1 1.5-1.5h13.19L21.438 1.5z\"/></svg>";
const iconSourcegraph = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M17.897 3.84a2.38 2.38 0 1 1 3.09 3.623l-3.525 3.006-2.59-.919-.967-.342-1.625-.576 1.312-1.12.78-.665 3.525-3.007zm-8.27 13.313.78-.665 1.312-1.12-1.624-.575-.967-.344-2.59-.918-3.525 3.007a2.38 2.38 0 1 0 3.09 3.622l3.525-3.007zM8.724 7.37l2.592.92 2.09-1.784-.84-4.556a2.38 2.38 0 1 0-4.683.865l.841 4.555zm6.554 9.262-2.592-.92-2.091 1.784.842 4.557a2.38 2.38 0 0 0 4.682-.866l-.841-4.555zm8.186-.564a2.38 2.38 0 0 0-1.449-3.04l-4.365-1.55-.967-.342-1.625-.576-.966-.343-2.59-.92-.967-.342-1.624-.576-.967-.343-4.366-1.55a2.38 2.38 0 1 0-1.591 4.488l4.366 1.55.966.342 1.625.576.965.343 2.591.92.967.342 1.624.577.966.342 4.367 1.55a2.38 2.38 0 0 0 3.04-1.447\"/></svg>";
const iconAws = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M6.763 10.036c0 .296.032.535.088.71.064.176.144.368.256.576.04.063.056.127.056.183 0 .08-.048.16-.152.24l-.503.335a.383.383 0 0 1-.208.072c-.08 0-.16-.04-.239-.112a2.47 2.47 0 0 1-.287-.375 6.18 6.18 0 0 1-.248-.471c-.622.734-1.405 1.101-2.347 1.101-.67 0-1.205-.191-1.596-.574-.391-.384-.59-.894-.59-1.533 0-.678.239-1.23.726-1.644.487-.415 1.133-.623 1.955-.623.272 0 .551.024.846.064.296.04.6.104.918.176v-.583c0-.607-.127-1.03-.375-1.277-.255-.248-.686-.367-1.3-.367-.28 0-.568.031-.863.103-.295.072-.583.16-.862.272a2.287 2.287 0 0 1-.28.104.488.488 0 0 1-.127.023c-.112 0-.168-.08-.168-.247v-.391c0-.128.016-.224.056-.28a.597.597 0 0 1 .224-.167c.279-.144.614-.264 1.005-.36a4.84 4.84 0 0 1 1.246-.151c.95 0 1.644.216 2.091.647.439.43.662 1.085.662 1.963v2.586zm-3.24 1.214c.263 0 .534-.048.822-.144.287-.096.543-.271.758-.51.128-.152.224-.32.272-.512.047-.191.08-.423.08-.694v-.335a6.66 6.66 0 0 0-.735-.136 6.02 6.02 0 0 0-.75-.048c-.535 0-.926.104-1.19.32-.263.215-.39.518-.39.917 0 .375.095.655.295.846.191.2.47.296.838.296zm6.41.862c-.144 0-.24-.024-.304-.08-.064-.048-.12-.16-.168-.311L7.586 5.55a1.398 1.398 0 0 1-.072-.32c0-.128.064-.2.191-.2h.783c.151 0 .255.025.31.08.065.048.113.16.16.312l1.342 5.284 1.245-5.284c.04-.16.088-.264.151-.312a.549.549 0 0 1 .32-.08h.638c.152 0 .256.025.32.08.063.048.12.16.151.312l1.261 5.348 1.381-5.348c.048-.16.104-.264.16-.312a.52.52 0 0 1 .311-.08h.743c.127 0 .2.065.2.2 0 .04-.009.08-.017.128a1.137 1.137 0 0 1-.056.2l-1.923 6.17c-.048.16-.104.263-.168.311a.51.51 0 0 1-.303.08h-.687c-.151 0-.255-.024-.32-.08-.063-.056-.119-.16-.15-.32l-1.238-5.148-1.23 5.14c-.04.16-.087.264-.15.32-.065.056-.177.08-.32.08zm10.256.215c-.415 0-.83-.048-1.229-.143-.399-.096-.71-.2-.918-.32-.128-.071-.215-.151-.247-.223a.563.563 0 0 1-.048-.224v-.407c0-.167.064-.247.183-.247.048 0 .096.008.144.024.048.016.12.048.2.08.271.12.566.215.878.279.319.064.63.096.95.096.502 0 .894-.088 1.165-.264a.86.86 0 0 0 .415-.758.777.777 0 0 0-.215-.559c-.144-.151-.416-.287-.807-.415l-1.157-.36c-.583-.183-1.014-.454-1.277-.813a1.902 1.902 0 0 1-.4-1.158c0-.335.073-.63.216-.886.144-.255.335-.479.575-.654.24-.184.51-.32.83-.415.32-.096.655-.136 1.006-.136.175 0 .359.008.535.032.183.024.35.056.518.088.16.04.312.08.455.127.144.048.256.096.336.144a.69.69 0 0 1 .24.2.43.43 0 0 1 .071.263v.375c0 .168-.064.256-.184.256a.83.83 0 0 1-.303-.096 3.652 3.652 0 0 0-1.532-.311c-.455 0-.815.071-1.062.223-.248.152-.375.383-.375.71 0 .224.08.416.24.567.159.152.454.304.877.44l1.134.358c.574.184.99.44 1.237.767.247.327.367.702.367 1.117 0 .343-.072.655-.207.926-.144.272-.336.511-.583.703-.248.2-.543.343-.886.447-.36.111-.734.167-1.142.167zM21.698 16.207c-2.626 1.94-6.442 2.969-9.722 2.969-4.598 0-8.74-1.7-11.87-4.526-.247-.223-.024-.527.272-.351 3.384 1.963 7.559 3.153 11.877 3.153 2.914 0 6.114-.607 9.06-1.852.439-.2.814.287.383.607zM22.792 14.961c-.336-.43-2.22-.207-3.074-.103-.255.032-.295-.192-.063-.36 1.5-1.053 3.967-.75 4.254-.399.287.36-.08 2.826-1.485 4.007-.215.184-.423.088-.327-.151.32-.79 1.03-2.57.695-2.994z\"/></svg>";
const iconDeepseek = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M23.748 4.651c-.254-.124-.364.113-.512.233-.051.04-.094.09-.137.137-.372.397-.806.657-1.373.626-.829-.046-1.537.214-2.163.848-.133-.782-.575-1.248-1.247-1.548-.352-.155-.708-.311-.955-.65-.172-.24-.219-.509-.305-.774-.055-.16-.11-.323-.293-.35-.2-.031-.278.136-.356.276-.313.572-.434 1.202-.422 1.84.027 1.436.633 2.58 1.838 3.393.137.094.172.187.129.323-.082.28-.18.553-.266.833-.055.179-.137.218-.328.14a5.5 5.5 0 0 1-1.737-1.179c-.857-.828-1.631-1.743-2.597-2.46a12 12 0 0 0-.689-.47c-.985-.957.13-1.743.387-1.836.27-.098.094-.433-.778-.428-.872.003-1.67.295-2.687.685a3 3 0 0 1-.465.136 9.6 9.6 0 0 0-2.883-.101c-1.885.21-3.39 1.1-4.497 2.622C.082 8.776-.231 10.854.152 13.02c.403 2.284 1.568 4.175 3.36 5.653 1.857 1.533 3.997 2.284 6.438 2.14 1.482-.085 3.132-.284 4.994-1.86.47.234.962.328 1.78.398.629.058 1.235-.031 1.705-.129.735-.155.684-.836.418-.961-2.155-1.004-1.682-.595-2.112-.926 1.095-1.295 2.768-3.598 3.284-6.733.05-.346.115-.834.108-1.114-.004-.171.035-.238.23-.257a4.2 4.2 0 0 0 1.545-.475c1.397-.763 1.96-2.016 2.093-3.517.02-.23-.004-.467-.247-.588M11.58 18.168c-2.088-1.642-3.101-2.183-3.52-2.16-.39.024-.32.472-.234.763.09.288.207.487.371.74.114.167.192.416-.113.603-.673.416-1.842-.14-1.897-.168-1.361-.801-2.5-1.86-3.301-3.306-.775-1.393-1.225-2.888-1.299-4.482-.02-.385.094-.522.477-.592a4.7 4.7 0 0 1 1.53-.038c2.131.311 3.946 1.264 5.467 2.774.868.86 1.525 1.887 2.202 2.89.72 1.066 1.494 2.082 2.48 2.915.348.291.626.513.892.677-.802.09-2.14.109-3.055-.615zm1.001-6.44a.306.306 0 0 1 .415-.287.3.3 0 0 1 .113.074.3.3 0 0 1 .086.214c0 .17-.136.307-.308.307a.303.303 0 0 1-.306-.307m3.11 1.596c-.2.081-.4.151-.591.16a1.25 1.25 0 0 1-.798-.254c-.274-.23-.47-.358-.551-.758a1.7 1.7 0 0 1 .015-.588c.07-.327-.007-.537-.238-.727-.188-.156-.426-.199-.689-.199a.6.6 0 0 1-.254-.078.253.253 0 0 1-.114-.358 1 1 0 0 1 .192-.21c.356-.202.767-.136 1.146.016.352.144.618.408 1.001.782.392.451.462.576.685.915.176.264.336.536.446.848.066.194-.02.353-.25.45\"/></svg>";
const iconWarp = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M12.035 2.723h9.253A2.712 2.712 0 0 1 24 5.435v10.529a2.712 2.712 0 0 1-2.712 2.713H8.047Zm-1.681 2.6L6.766 19.677h5.598l-.399 1.6H2.712A2.712 2.712 0 0 1 0 18.565V8.036a2.712 2.712 0 0 1 2.712-2.712Z\"/></svg>";
const iconCopilot = "<svg fill=\"currentColor\" role=\"img\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M23.922 16.997C23.061 18.492 18.063 22.02 12 22.02 5.937 22.02.939 18.492.078 16.997A.641.641 0 0 1 0 16.741v-2.869a.883.883 0 0 1 .053-.22c.372-.935 1.347-2.292 2.605-2.656.167-.429.414-1.055.644-1.517a10.098 10.098 0 0 1-.052-1.086c0-1.331.282-2.499 1.132-3.368.397-.406.89-.717 1.474-.952C7.255 2.937 9.248 1.98 11.978 1.98c2.731 0 4.767.957 6.166 2.093.584.235 1.077.546 1.474.952.85.869 1.132 2.037 1.132 3.368 0 .368-.014.733-.052 1.086.23.462.477 1.088.644 1.517 1.258.364 2.233 1.721 2.605 2.656a.841.841 0 0 1 .053.22v2.869a.641.641 0 0 1-.078.256Zm-11.75-5.992h-.344a4.359 4.359 0 0 1-.355.508c-.77.947-1.918 1.492-3.508 1.492-1.725 0-2.989-.359-3.782-1.259a2.137 2.137 0 0 1-.085-.104L4 11.746v6.585c1.435.779 4.514 2.179 8 2.179 3.486 0 6.565-1.4 8-2.179v-6.585l-.098-.104s-.033.045-.085.104c-.793.9-2.057 1.259-3.782 1.259-1.59 0-2.738-.545-3.508-1.492a4.359 4.359 0 0 1-.355-.508Zm2.328 3.25c.549 0 1 .451 1 1v2c0 .549-.451 1-1 1-.549 0-1-.451-1-1v-2c0-.549.451-1 1-1Zm-5 0c.549 0 1 .451 1 1v2c0 .549-.451 1-1 1-.549 0-1-.451-1-1v-2c0-.549.451-1 1-1Zm3.313-6.185c.136 1.057.403 1.913.878 2.497.442.544 1.134.938 2.344.938 1.573 0 2.292-.337 2.657-.751.384-.435.558-1.15.558-2.361 0-1.14-.243-1.847-.705-2.319-.477-.488-1.319-.862-2.824-1.025-1.487-.161-2.192.138-2.533.529-.269.307-.437.808-.438 1.578v.021c0 .265.021.562.063.893Zm-1.626 0c.042-.331.063-.628.063-.894v-.02c-.001-.77-.169-1.271-.438-1.578-.341-.391-1.046-.69-2.533-.529-1.505.163-2.347.537-2.824 1.025-.462.472-.705 1.179-.705 2.319 0 1.211.175 1.926.558 2.361.365.414 1.084.751 2.657.751 1.21 0 1.902-.394 2.344-.938.475-.584.742-1.44.878-2.497Z\"/></svg>";

const AGENT_CATALOG = [
  { id: 'hermes', name: 'Hermes', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: 'AppData/Local/hermes', os: 'win' }, { rel: '.hermes' }, { rel: '.config/hermes', os: 'lin' }],
    configs: [{ rel: 'AppData/Local/hermes/.env', format: 'env' }, { rel: 'AppData/Local/hermes/config.yaml', format: 'yaml' },
      // coverage audit 2026-12-01: the auth/token store beside the two declared configs held keys the scan never opened.
      { rel: 'AppData/Local/hermes/auth.json', format: 'json' }],
    // built-in catalogue counted verbatim, never key slots. a missing file reports null.
    builtinCatalogue: { rel: 'AppData/Local/hermes/models_dev_cache.json', kind: 'models-map' },
    overrideLayout: { kind: 'env-yaml', nativeEnv: { OPENROUTER_API_KEY: { endpointEnv: 'OPENROUTER_BASE_URL', protocol: 'openai' } } },
    bins: ['hermes'] },
  { id: 'zcode', name: 'ZCode', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.zcode' }],
    configs: [{ rel: '.zcode/v2/provider_config.json', format: 'json' },
      // Coverage audit 2026-12-01 (proven present): the live provider map (its key
      // material was previously parsed only to COUNT builtin: keys and thrown away) and
      // the app's own config snapshots (one-level star, supported by catalogCandidates).
      { rel: '.zcode/v2/config.json', format: 'json' },
      { rel: '.zcode/backup/*/backup.json', format: 'json' }],
    // Built-in provider catalogue (owner dispute resolved 2026-12-01): the SHIPPED
    // catalogue lives in the INSTALL dir, not under .zcode — 34 provider templates +
    // 10 built-in account plans on the verified machine, every entry endpoint-bearing.
    // Counting builtin: keys in .zcode/v2/config.json (instantiated plan instances) was
    // the wrong concept and reported 6. tryRoots are data-only install candidates;
    // CLOAK_CATALOGUE_ROOT overrides for tests and odd layouts; absent file -> 'none'.
    builtinCatalogue: {
      rel: 'resources/config/provider/zcode-builtin.json', kind: 'template-rules',
      tryRoots: ['%LOCALAPPDATA%/Programs/ZCode', 'D:/GLM/ZCode', 'C:/Program Files/ZCode', '$HOME/.local/opt/zcode'],
    },
    overrideLayout: { kind: 'inline-json', customFile: '.zcode/v2/provider_config.json', keyFiles: ['.zcode/v2/provider_config.json', '.zcode/v2/config.json'] },
    bins: [] },
  { id: 'qoder', name: 'Qoder', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.qoder' }],
    configs: [{ rel: '.qoder/settings.json', format: 'json' }],
    bins: [] },
  { id: 'opencode', name: 'OpenCode', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: iconOpencode,
    savedCredentials: '.local/share/opencode/opencode.db',
    serviceFiles: ['.local/state/opencode/service.json', '.local/state/opencode/service-local.json'],
    homes: [{ rel: '.config/opencode' }, { rel: '.opencode' }],
    configs: [{ rel: '.config/opencode/opencode.json', format: 'json' }],
    builtinCatalogue: { rel: '.cache/opencode/models.json', kind: 'models-map' },
    overrideLayout: { kind: 'split-json', keyFile: '.local/share/opencode/auth.json', endpointFile: '.config/opencode/opencode.json' },
    bins: ['opencode'] },
  // freebuff keeps its BYOK refs in connections.json but the keys live encrypted in
  // state.json.auth-secrets, so write stays 'unsupported' (owner machine 2026-11-27).
  { id: 'freebuff', name: 'Freebuff', pickable: true, multiProvider: true, resolvable: true, write: 'unsupported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.config/freebuff-desktop' }, { rel: '.config/freebuff' }],
    configs: [{ rel: '.config/freebuff/byok/connections.json', format: 'json' }, { rel: '.config/freebuff-desktop/state.json.auth-secrets.json', format: 'json' },
      // Coverage audit 2026-12-01 (proven present, 31KB): the live state file whose
      // auth-secrets split-out is scanned above — provider/model/baseUrl wiring lives
      // in the parent and was never opened.
      { rel: '.config/freebuff-desktop/state.json', format: 'json' }],
    bins: [] },
  // autoclaw providers are Chromium os_crypt AES-256-GCM (enc-chromium): readable in the owner session,
  // tier 3 for the service until the owner-session pass runs (owner machine 2026-12-01).
  { id: 'autoclaw', name: 'AutoClaw', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: 'AppData/Roaming/AutoClaw-oversea-official', os: 'win' }, { rel: 'AppData/Roaming/AutoClaw', os: 'win' }, { rel: 'AppData/Local/AutoClaw 2', os: 'win' }],
    configs: [
      { rel: 'AppData/Roaming/AutoClaw-oversea-official/accounts/*/third-party-providers.enc', format: 'enc-chromium' },
      { rel: 'AppData/Roaming/AutoClaw/accounts/*/third-party-providers.enc', format: 'enc-chromium' },
      { rel: 'AppData/Local/AutoClaw 2/accounts/*/third-party-providers.enc', format: 'enc-chromium' },
    ],
    bins: [] },
  // the zro picking exclusion is revoked, zro is off the device.
  { id: 'zro', name: 'zro CLI', pickable: true, multiProvider: false, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.config/zro' }],
    configs: [{ rel: '.config/zro/credentials.json', format: 'json' }],
    bins: [] },
  // write names the FILE FORMAT only. keychain apps read detected-unsupported until a writable key+URL line exists.
  { id: 'claude-code', name: 'Claude Code', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconClaude,
    homes: [{ rel: '.claude' }],
    configs: [{ rel: '.claude.json', format: 'json' }],
    bins: ['claude'] },
  { id: 'codex', name: 'Codex CLI', pickable: true, multiProvider: true, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconOpenAI,
    homes: [{ rel: '.codex' }],
    configs: [{ rel: '.codex/config.toml', format: 'toml' }],
    bins: ['codex'] },
  { id: 'gemini', name: 'Gemini CLI', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconGemini,
    homes: [{ rel: '.gemini' }],
    configs: [{ rel: '.gemini/settings.json', format: 'json' }],
    bins: ['gemini'] },

  // R3: multiProvider/resolvable stay false where the research only reached '?', fail closed.
  { id: 'cursor', name: 'Cursor', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconCursor,
    homes: [{ rel: '.cursor' }],
    configs: [{ rel: '.cursor/mcp.json', format: 'json' }],
    bins: ['cursor', 'cursor-agent'] },
  { id: 'windsurf', name: 'Windsurf', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconWindsurf,
    homes: [{ rel: '.codeium/windsurf' }, { rel: '.windsurf' }],
    configs: [{ rel: '.codeium/windsurf/mcp_config.json', format: 'json' }, { rel: '.codeium/windsurf/mcp_settings.json', format: 'json' }],
    bins: ['windsurf'] },
  { id: 'codeium', name: 'Codeium (Windsurf legacy)', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconCodeium,
    homes: [{ rel: '.codeium' }],
    configs: [{ rel: '.codeium/windsurf/mcp_config.json', format: 'json' }],
    bins: ['codeium'] },
  { id: 'trae', name: 'Trae', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconTrae,
    homes: [{ rel: '.trae' }],
    configs: [{ rel: '.trae/mcp.json', format: 'json' }],
    bins: ['trae'] },
  { id: 'crush', name: 'Crush', pickable: true, multiProvider: false, resolvable: false, write: 'unsupported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.config/crush' }],
    configs: [{ rel: '.config/crush/crush.json', format: 'json' }, { rel: '.config/crush/.crush.json', format: 'json' }],
    bins: ['crush'] },
  { id: 'aider', name: 'Aider', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.aider' }],
    configs: [{ rel: '.aider.conf.yml', format: 'yaml' }, { rel: '.aider.model.settings.yml', format: 'yaml' }],
    bins: ['aider'] },
  { id: 'cline', name: 'Cline', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconCline,
    homes: [{ rel: '.cline' }],
    configs: [{ rel: '.cline/data/settings/cline_mcp_settings.json', format: 'json' }],
    bins: ['cline'] },
  { id: 'roo-code', name: 'Roo Code', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.roo' }],
    configs: [{ rel: '.roo/mcp.json', format: 'json' }],
    bins: [] },
  { id: 'continue', name: 'Continue', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.continue' }],
    configs: [{ rel: '.continue/config.yaml', format: 'yaml' }, { rel: '.continue/config.json', format: 'json' }],
    bins: ['cn', 'continue'] },
  { id: 'copilot', name: 'GitHub Copilot CLI', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconCopilot,
    homes: [{ rel: '.copilot' }, { rel: '.config/github-copilot' }],
    configs: [{ rel: '.copilot/mcp-config.json', format: 'json' }],
    bins: ['copilot', 'gh'] },
  { id: 'goose', name: 'Goose (Block)', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.config/goose', os: 'lin' }, { rel: 'AppData/goose', os: 'win' }],
    configs: [{ rel: '.config/goose/config.yaml', format: 'yaml' }, { rel: 'AppData/goose/config.yaml', format: 'yaml' }],
    bins: ['goose'] },
  // R3 split: two products under one kilo name, both provisional until confirmed on a real install. the
  // CLI's kilo.jsonc needs a tolerant parser the cloak does not have, so its write is 'unsupported'.
  { id: 'kilocode', name: 'Kilo Code', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'provisional', icon: null,
    homes: [{ rel: '.kilocode' }],
    configs: [{ rel: '.kilocode/mcp.json', format: 'json' }],
    bins: [] },
  { id: 'kilo', name: 'Kilo CLI', pickable: true, multiProvider: false, resolvable: false, write: 'unsupported', provenance: 'provisional', icon: null,
    homes: [{ rel: '.config/kilo' }],
    configs: [{ rel: '.config/kilo/kilo.jsonc', format: 'json' }],
    bins: [] },
  { id: 'grok', name: 'Grok CLI', pickable: true, multiProvider: true, resolvable: true, write: 'unsupported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.grok' }],
    configs: [{ rel: '.grok/config.toml', format: 'toml' }, { rel: '.grok/settings.json', format: 'json' }, { rel: '.grok/user-settings.json', format: 'json' }],
    bins: ['grok'] },
  { id: 'qwen-code', name: 'Qwen Code', pickable: true, multiProvider: true, resolvable: true, write: 'supported', provenance: 'trusted', icon: iconQwen,
    homes: [{ rel: '.qwen' }],
    configs: [{ rel: '.qwen/settings.json', format: 'json' }],
    bins: ['qwen', 'qwen-code'] },
  { id: 'antigravity', name: 'Antigravity', accountOnly: true, pickable: false, multiProvider: false, resolvable: false, write: 'unsupported', provenance: 'provisional', icon: null,
    homes: [{ rel: '.gemini/antigravity' }, { rel: '.antigravity' }],
    configs: [{ rel: '.gemini/antigravity/mcp_config.json', format: 'json' }],
    bins: [] },
  { id: 'zed', name: 'Zed', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconZed,
    homes: [{ rel: '.config/zed', os: 'lin' }, { rel: 'AppData/Zed', os: 'win' }, { rel: 'AppData/Roaming/Zed', os: 'win' }, { rel: 'Library/Application Support/Zed', os: 'mac' }],
    configs: [{ rel: '.config/zed/settings.json', format: 'json' }, { rel: 'AppData/Zed/settings.json', format: 'json' }, { rel: 'AppData/Roaming/Zed/settings.json', format: 'json' }, { rel: 'Library/Application Support/Zed/settings.json', format: 'json' }],
    bins: ['zed'] },
  { id: 'amp', name: 'Amp (Sourcegraph)', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconSourcegraph,
    homes: [{ rel: '.config/amp' }],
    configs: [{ rel: '.config/amp/settings.json', format: 'json' }],
    bins: ['amp'] },
  { id: 'kiro-cli', name: 'Kiro CLI (AWS)', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.kiro' }],
    configs: [{ rel: '.kiro/settings/mcp.json', format: 'json' }],
    bins: ['kiro-cli', 'kiro'] },
  // Kiro Crew keeps its config INSIDE the parent dot-dir (nested-home rule). format-level write is real;
  // app-side acceptance of a cloak reference is unproven.
  { id: 'kiro-crew', name: 'Kiro Crew', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.kiro/crew' }],
    configs: [{ rel: '.kiro/crew/config.json', format: 'json' }],
    bins: ['KiroCrew'] },
  { id: 'amazon-q', name: 'Amazon Q', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconAws,
    homes: [{ rel: '.aws/amazonq' }],
    configs: [{ rel: '.aws/amazonq/mcp.json', format: 'json' }],
    bins: ['q', 'amazonq'] },
  { id: 'augment', name: 'Augment CLI', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.augment' }],
    configs: [{ rel: '.augment/settings.json', format: 'json' }],
    bins: ['auggie'] },
  { id: 'openhands', name: 'OpenHands', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.openhands' }],
    configs: [{ rel: '.openhands/config.json', format: 'json' }],
    bins: [] },
  { id: 'zencoder', name: 'Zencoder', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: null,
    homes: [{ rel: '.zencoder' }],
    configs: [{ rel: '.zencoder/mcp.json', format: 'json' }],
    bins: [] },
  // the .dsh home is inferred, so provisional: a bare dir lists at low confidence only.
  { id: 'deepseek', name: 'DeepSeek CLI', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'provisional', icon: iconDeepseek,
    homes: [{ rel: '.deepseek' }, { rel: '.dsh' }],
    configs: [{ rel: '.deepseek/config.json', format: 'json' }],
    bins: ['deepseek', 'dsh'] },
  { id: 'warp', name: 'Warp', pickable: true, multiProvider: false, resolvable: false, write: 'supported', provenance: 'trusted', icon: iconWarp,
    homes: [{ rel: '.warp' }],
    configs: [{ rel: '.warp/launch_configurations/mcp.json', format: 'json' }],
    bins: ['warp'] },
  { id: 'claude-desktop', name: 'Claude Desktop', accountOnly: true, pickable: false, multiProvider: false, resolvable: false, write: 'unsupported', provenance: 'trusted', icon: iconClaude,
    homes: [{ rel: 'AppData/Roaming/Claude', os: 'win' }, { rel: 'Library/Application Support/Claude', os: 'mac' }, { rel: '.config/claude-desktop', os: 'lin' }],
    configs: [{ rel: 'AppData/Roaming/Claude/claude_desktop_config.json', format: 'json' }, { rel: 'Library/Application Support/Claude/claude_desktop_config.json', format: 'json' }, { rel: '.config/claude-desktop/claude_desktop_config.json', format: 'json' }],
    bins: [] },
];

// G2: the discovery `vendor` signal counts only these curated LLM hosts (suffix match, fail closed).
// providerFromUrl alone would call any public host a vendor; a generic SaaS host is never evidence.
const LLM_VENDOR_HOSTS = [
  'openai.com', 'openai.azure.com', 'anthropic.com', 'generativelanguage.googleapis.com',
  'openrouter.ai', 'groq.com', 'together.ai', 'novita.ai', 'deepseek.com', 'mistral.ai',
  'cohere.com', 'x.ai', 'perplexity.ai', 'fireworks.ai', 'moonshot.cn', 'siliconflow.cn',
  'dashscope.aliyuncs.com', 'bigmodel.cn', 'cerebras.ai',
];

module.exports = { AGENT_CATALOG, LLM_VENDOR_HOSTS };
