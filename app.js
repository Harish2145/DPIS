async function uploadFile(){

const fileInput = document.getElementById("file");
const jwt = document.getElementById("jwt").value;

const file = fileInput.files[0];

const formData = new FormData();
formData.append("file", file);

const res = await fetch("https://api.pinata.cloud/pinning/pinFileToIPFS",{
method:"POST",
headers:{
Authorization:`Bearer ${jwt}`
},
body:formData
});

const data = await res.json();

const cid = data.IpfsHash;

document.getElementById("cid").innerText = cid;

document.getElementById("ipfslink").innerHTML =
`https://gateway.pinata.cloud/ipfs/${cid}`;

}

function copyCID(){

const cid = document.getElementById("cid").innerText;

navigator.clipboard.writeText(cid);

alert("CID Copied");

}
